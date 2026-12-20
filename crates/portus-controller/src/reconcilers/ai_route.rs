//! AIRoute reconciler: bind to Gateway listeners like an HTTPRoute, turn the
//! body-field matches into `portus-body-*` header matches the data plane's
//! scanner satisfies, and point each rule at its provider's synthetic
//! Service.

use std::sync::Arc;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use serde_json::json;

use super::http_route::bind_to_parents;
use super::{ReconcileContext, ReconcileError};
use crate::ai_types::{AIRoute, AIRouteMatch, AIStringMatch};
use crate::status;
use crate::store::{
    AIJwtState, AIOnBehalfOfState, AIRouteRuleState, AIRouteState, BackendRefState, ConfigStore, HTTPFilterState, HTTPRouteMatchState,
    NamespacedName, RouteKind,
};

/// Header-match name the data plane resolves from the body's `model`.
pub const MODEL_HEADER: &str = "portus-body-model";
/// Header-match name the data plane resolves from the body's `stream`.
pub const STREAM_HEADER: &str = "portus-body-stream";
/// Header-match name the data plane resolves from a JSON-RPC body's `method`.
pub const METHOD_HEADER: &str = "portus-body-method";
/// Header-match name the data plane resolves from `params.name` of a
/// JSON-RPC `tools/call`.
pub const TOOL_HEADER: &str = "portus-body-tool";

/// One AIRoute match as the HTTPRoute-shaped state the compiler consumes.
/// `Err` names the field that could not be converted.
pub fn convert_match(m: &AIRouteMatch) -> Result<HTTPRouteMatchState, String> {
    let path = m.path.as_ref().map(|p| {
        (
            p.value.clone().unwrap_or_else(|| "/".to_string()),
            p.match_type.clone().unwrap_or_else(|| "PathPrefix".to_string()),
        )
    });
    let mut headers: Vec<(String, String, String)> = m
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone(), h.match_type.clone().unwrap_or_else(|| "Exact".to_string())))
        .collect();
    // A request speaks one dialect: LLM fields and MCP fields never both apply.
    let llm = m.model.is_some() || m.stream.is_some();
    let mcp = m.method.is_some() || m.tool.is_some();
    if llm && mcp {
        return Err("a match cannot combine model/stream with method/tool".to_string());
    }
    if let Some(model) = &m.model {
        let (value, match_type) = string_match("model", model)?;
        headers.push((MODEL_HEADER.to_string(), value, match_type));
    }
    if let Some(stream) = m.stream {
        headers.push((STREAM_HEADER.to_string(), stream.to_string(), "Exact".to_string()));
    }
    if let Some(method) = &m.method {
        let (value, match_type) = string_match("method", method)?;
        headers.push((METHOD_HEADER.to_string(), value, match_type));
    }
    if let Some(tool) = &m.tool {
        let (value, match_type) = string_match("tool", tool)?;
        headers.push((TOOL_HEADER.to_string(), value, match_type));
    }
    Ok(HTTPRouteMatchState { path, headers, method: None, query_params: Vec::new() })
}

/// `Exact` and `RegularExpression` map straight onto header match types;
/// `Prefix` becomes an anchored regex on the escaped value.
fn string_match(field: &str, m: &AIStringMatch) -> Result<(String, String), String> {
    match m.match_type.as_deref().unwrap_or("Exact") {
        "Exact" => Ok((m.value.clone(), "Exact".to_string())),
        "RegularExpression" => {
            regex::Regex::new(&m.value).map_err(|e| format!("{field} regex {:?}: {e}", m.value))?;
            Ok((m.value.clone(), "RegularExpression".to_string()))
        }
        "Prefix" => Ok((format!("^{}", regex::escape(&m.value)), "RegularExpression".to_string())),
        other => Err(format!("{field} match type {other:?} is not Exact, Prefix or RegularExpression")),
    }
}

/// `auth.jwt` normalised: an `https://` (or `http://`) issuer without a
/// trailing slash, the tenant and groups claims defaulted to `groups`. No
/// tools claim is read unless `toolsClaim` names one.
pub fn jwt_state(spec: &crate::ai_types::AIJwtSpec, route_namespace: &str) -> Result<AIJwtState, String> {
    let issuer = spec.issuer.trim().trim_end_matches('/');
    let identity_provider = match (&spec.identity_provider_ref, issuer.is_empty()) {
        (Some(r), true) if !r.name.is_empty() => Some(NamespacedName { namespace: r.namespace.clone().unwrap_or_else(|| route_namespace.to_string()), name: r.name.clone() }),
        (None, false) => {
            if !(issuer.starts_with("https://") || issuer.starts_with("http://")) || issuer.len() < 9 {
                return Err(format!("issuer {:?} must be an https:// URL", spec.issuer));
            }
            None
        }
        _ => return Err("name exactly one of issuer and identityProviderRef".to_string()),
    };
    let claim = |v: Option<&str>, default: &str| -> Result<String, String> {
        let c = v.map(str::trim).unwrap_or(default);
        if c.is_empty() || c.contains(|ch: char| ch.is_whitespace()) {
            return Err(format!("claim name {c:?} is invalid"));
        }
        Ok(c.to_string())
    };
    let scopes: Vec<String> = match &spec.scopes {
        Some(list) => list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_string).collect(),
        None => ["openid", "profile", "email", "groups"].iter().map(|s| s.to_string()).collect(),
    };
    if scopes.iter().any(|s| s.contains(|ch: char| ch.is_whitespace() || ch == '"')) {
        return Err("scopes must not contain whitespace or quotes".to_string());
    }
    let tools_any = match spec.tools.as_deref().map(str::trim) {
        None => false,
        Some("Any") if spec.tools_claim.is_some() || spec.tools_by_group.is_some() => {
            return Err("tools: Any grants every tool, so it cannot be combined with toolsClaim or toolsByGroup".to_string())
        }
        Some("Any") => true,
        Some(other) => return Err(format!("tools {other:?} is not Any")),
    };
    let tools_by_group: Vec<(String, Vec<String>)> = spec
        .tools_by_group
        .iter()
        .flatten()
        .map(|(g, tools)| (g.trim().to_string(), tools.iter().map(|t| t.trim()).filter(|t| !t.is_empty()).map(str::to_string).collect::<Vec<_>>()))
        .collect();
    if tools_by_group.iter().any(|(g, _)| g.is_empty()) {
        return Err("toolsByGroup has an empty group name".to_string());
    }
    let audience = spec.audience.trim();
    if audience.is_empty() {
        return Err("audience is required: tokens must carry it as aud".to_string());
    }
    Ok(AIJwtState {
        issuer: issuer.to_string(),
        identity_provider,
        audience: audience.to_string(),
        tenant_claim: claim(spec.tenant_claim.as_deref(), "groups")?,
        tools_claim: spec.tools_claim.as_deref().map(|c| claim(Some(c), "")).transpose()?,
        tools_any,
        scopes: scopes.join(" "),
        groups_claim: claim(spec.groups_claim.as_deref(), "groups")?,
        tools_by_group,
    })
}

/// `auth.onBehalfOf` normalised: a lower-case header name (default
/// `x-portus-on-behalf-of`) and at least one trusted key.
pub fn on_behalf_of_state(spec: &crate::ai_types::AIOnBehalfOfSpec) -> Result<AIOnBehalfOfState, String> {
    let header = spec.header.as_deref().map(str::trim).filter(|h| !h.is_empty()).unwrap_or("x-portus-on-behalf-of").to_ascii_lowercase();
    // RFC 7230 token characters; what the data plane's header map accepts.
    let token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    if header.is_empty() || !header.chars().all(token) {
        return Err(format!("header {header:?} is not a valid header name"));
    }
    let trusted_keys: Vec<String> = spec.trusted_keys.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).map(str::to_string).collect();
    if trusted_keys.is_empty() {
        return Err("trustedKeys must name at least one key (name, tenant/name, tenant/* or label:key=value)".to_string());
    }
    for k in &trusted_keys {
        trusted_key_form(k)?;
    }
    Ok(AIOnBehalfOfState { header, trusted_keys })
}

/// One `trustedKeys` entry is `name`, `tenant/name`, `tenant/*` or
/// `label:key=value`. A bare `*` or `*/…` would trust every key and is
/// refused: an agent could then name any user.
fn trusted_key_form(k: &str) -> Result<(), String> {
    if let Some(label) = k.strip_prefix("label:") {
        return match label.split_once('=') {
            Some((key, _)) if !key.is_empty() => Ok(()),
            _ => Err(format!("trustedKeys entry {k:?} must be label:key=value")),
        };
    }
    let wildcard_all = k == "*" || k.starts_with("*/");
    let bad = match k.split_once('/') {
        Some((tenant, name)) => tenant.is_empty() || name.is_empty() || (name.contains('*') && name != "*") || name.contains('/'),
        None => k.contains('*'),
    };
    if wildcard_all || bad {
        return Err(format!("trustedKeys entry {k:?} must be name, tenant/name, tenant/* or label:key=value"));
    }
    Ok(())
}

/// A rule's `urlRewrite` as the HTTPRoute filter state the compiler consumes.
pub fn rewrite_filter(rw: &crate::ai_types::AIUrlRewrite) -> Result<HTTPFilterState, String> {
    let Some(pm) = rw.path.as_ref() else { return Err("urlRewrite.path is required".to_string()) };
    let (path, path_type) = match pm.modifier_type.as_deref().unwrap_or("") {
        "ReplaceFullPath" => (pm.replace_full_path.clone().ok_or("urlRewrite.path.replaceFullPath is required for ReplaceFullPath")?, "ReplaceFullPath"),
        "ReplacePrefixMatch" => (pm.replace_prefix_match.clone().ok_or("urlRewrite.path.replacePrefixMatch is required for ReplacePrefixMatch")?, "ReplacePrefixMatch"),
        other => return Err(format!("urlRewrite.path.type {other:?} is not ReplaceFullPath or ReplacePrefixMatch")),
    };
    if !path.starts_with('/') {
        return Err(format!("urlRewrite path {path:?} must start with /"));
    }
    Ok(HTTPFilterState::URLRewrite { hostname: None, path: Some(path), path_type: Some(path_type.to_string()) })
}

/// Why `auth` does not say how callers authenticate, if it does not: a
/// route must name its credentials or say `none: {}`, never be open by
/// omission.
fn auth_required(auth: Option<&crate::ai_types::AIRouteAuth>) -> Option<&'static str> {
    let Some(a) = auth else {
        return Some("spec.auth is required: set apiKeys, jwt, or none: {} to serve the route open");
    };
    match (a.none.is_some(), a.api_keys.is_some() || a.jwt.is_some()) {
        (true, true) => Some("auth.none cannot be combined with apiKeys or jwt"),
        (true, false) if a.on_behalf_of.is_some() => Some("auth.onBehalfOf needs apiKeys; it cannot be combined with none"),
        (false, false) => Some("auth names no credential: set apiKeys, jwt, or none: {} to serve the route open"),
        _ => None,
    }
}

/// Build the route state and its status conditions without touching the API.
pub fn reconcile_inner(route: &AIRoute, store: &ConfigStore) -> Result<(AIRouteState, Vec<Condition>), ReconcileError> {
    route.metadata.name.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.name".into()))?;
    let namespace =
        route.metadata.namespace.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".into()))?;
    let generation = route.metadata.generation.unwrap_or(0).max(1);

    let route_ns_labels = store.namespace_labels.get(namespace).map(|v| v.value().clone()).unwrap_or_default();
    let mut parent_refs = bind_to_parents(&route.spec.parent_refs, "AIRoute", namespace, &route_ns_labels, &route.spec.hostnames, store);
    // Not attached anywhere, so the compiler never serves it.
    let auth_problem = auth_required(route.spec.auth.as_ref());
    if auth_problem.is_some() {
        for p in &mut parent_refs {
            p.accepted = false;
            p.reject_reason = Some("AuthRequired".to_string());
        }
    }

    let mut rules = Vec::with_capacity(route.spec.rules.len());
    let mut problems: Vec<String> = Vec::new();
    for (i, rule) in route.spec.rules.iter().enumerate() {
        let mut matches = Vec::with_capacity(rule.matches.len());
        for m in &rule.matches {
            match convert_match(m) {
                Ok(state) => matches.push(state),
                Err(e) => problems.push(format!("rule {i}: {e}")),
            }
        }
        // One provider per rule: the upstream TLS name is a route property,
        // so two providers with different hosts cannot share a rule yet.
        let provider_name = match rule.provider_refs.as_slice() {
            [one] => Some(one.name.clone()),
            [] => {
                problems.push(format!("rule {i}: providerRefs is empty"));
                None
            }
            _ => {
                problems.push(format!("rule {i}: one providerRef per rule in this version"));
                None
            }
        };
        let provider = NamespacedName { namespace: namespace.to_string(), name: provider_name.clone().unwrap_or_default() };
        let backend_refs = match provider_name.as_deref().and_then(|_| store.ai.providers.get(&provider)) {
            Some(p) => vec![BackendRefState {
                namespace: namespace.to_string(),
                name: p.service_name(),
                port: p.port,
                weight: 1,
                filters: Vec::new(),
            }],
            None => {
                if let Some(pn) = &provider_name {
                    problems.push(format!("rule {i}: AIProvider {namespace}/{pn} not found or not accepted"));
                }
                Vec::new()
            }
        };
        let filters = match rule.url_rewrite.as_ref().map(rewrite_filter) {
            Some(Ok(f)) => vec![f],
            Some(Err(e)) => {
                problems.push(format!("rule {i}: {e}"));
                Vec::new()
            }
            None => Vec::new(),
        };
        rules.push(AIRouteRuleState { matches, backend_refs, provider, filters });
    }

    // An auth.jwt that fails validation, or names a missing IdentityProvider,
    // still authenticates the route: it compiles to a policy naming no issuer
    // and accepting no key, so every request is refused with 401 instead of
    // the route being served open or on half its credentials.
    let mut jwt_invalid = false;
    let jwt = match route.spec.auth.as_ref().and_then(|a| a.jwt.as_ref()) {
        Some(j) => match jwt_state(j, namespace) {
            Ok(state) => Some(state),
            Err(e) => {
                problems.push(format!("auth.jwt: {e}"));
                jwt_invalid = true;
                Some(AIJwtState::default())
            }
        },
        None => None,
    };
    let missing_idp = jwt.as_ref().and_then(|j| j.identity_provider.as_ref()).filter(|k| !store.idp.providers.contains_key(*k)).cloned();
    if let Some(k) = &missing_idp {
        problems.push(format!("auth.jwt: {}", super::identity_provider::not_found_message(store, k)));
    }
    let keys = jwt.as_ref().filter(|j| !j.issuer.is_empty()).map(|j| super::jwt_auth_policy::keys_condition(store, namespace, &[(&j.issuer, None)], generation));
    let no_keys = keys.as_ref().is_some_and(|k| k.status == "False");
    if let Some(k) = keys.as_ref().filter(|_| no_keys) {
        problems.push(format!("auth.jwt: {}", k.message));
    }
    let on_behalf_of = match route.spec.auth.as_ref().and_then(|a| a.on_behalf_of.as_ref()) {
        Some(o) => match on_behalf_of_state(o) {
            Ok(state) => Some(state),
            Err(e) => {
                problems.push(format!("auth.onBehalfOf: {e}"));
                None
            }
        },
        None => None,
    };
    let resolved = problems.is_empty();
    let accepted = parent_refs.iter().any(|p| p.accepted);
    let state = AIRouteState {
        namespace: namespace.to_string(),
        hostnames: route.spec.hostnames.clone(),
        parent_refs,
        rules,
        api_keys: !jwt_invalid && missing_idp.is_none() && route.spec.auth.as_ref().is_some_and(|a| a.api_keys.is_some()),
        jwt,
        on_behalf_of,
        generation,
        creation_timestamp: route.metadata.creation_timestamp.clone(),
    };

    let reject = state.parent_refs.iter().find_map(|p| p.reject_reason.clone());
    let mut conditions = vec![match auth_problem {
        Some(why) => status::build_condition("Accepted", false, "AuthRequired", why, generation),
        None => status::build_condition(
            "Accepted",
            accepted,
            if accepted { "Accepted" } else { reject.as_deref().unwrap_or("NoMatchingParent") },
            if accepted { "Route accepted by a parent listener" } else { "No parent listener accepts this route" },
            generation,
        ),
    }];
    let problem_text = problems.join("; ");
    let unresolved_reason = match (missing_idp.is_some(), jwt_invalid, no_keys) {
        (true, _, _) => "IdentityProviderNotFound",
        (false, true, _) => "InvalidAuthJwt",
        (false, false, true) => "JWKSUnavailable",
        (false, false, false) => "BackendNotFound",
    };
    conditions.push(status::build_condition(
        "ResolvedRefs",
        resolved,
        if resolved { "ResolvedRefs" } else { unresolved_reason },
        if resolved { "All providers resolved" } else { &problem_text },
        generation,
    ));
    let mcp = state.rules.iter().any(|r| store.ai.providers.get(&r.provider).is_some_and(|p| p.r#type.starts_with("mcp")));
    if let Some(j) = state.jwt.as_ref().filter(|_| mcp && !jwt_invalid) {
        let by_group = route.spec.auth.as_ref().and_then(|a| a.jwt.as_ref()).and_then(|s| s.tools_by_group.as_ref());
        let (named, reason, message) = if j.tools_any || j.tools_claim.is_some() || by_group.is_some_and(|m| !m.is_empty()) {
            (true, "Named", "auth.jwt names where tool grants come from")
        } else if by_group.is_some() {
            (false, "EmptyToolsByGroup", "auth.jwt.toolsByGroup is empty, so it grants no tool and every tools/call is refused: list tools per group in auth.jwt.toolsByGroup, or set auth.jwt.tools: Any (every authenticated caller may call every tool)")
        } else {
            (false, "NoToolSource", "auth.jwt names no tools source, so every tools/call is refused: set auth.jwt.toolsByGroup (tools per group), auth.jwt.toolsClaim (a token claim listing tools, such as scope) or auth.jwt.tools: Any (every authenticated caller may call every tool)")
        };
        conditions.push(status::build_condition("ToolGrants", named, reason, message, generation));
    }
    let programmed = accepted && resolved && store.is_programmed();
    conditions.push(status::build_condition(
        "Programmed",
        programmed,
        if programmed { "Programmed" } else { "NotProgrammed" },
        if programmed { "Configuration programmed in data plane" } else { "Waiting for data plane to apply configuration" },
        generation,
    ));
    Ok((state, conditions))
}

pub async fn reconcile_ai_route(route: Arc<AIRoute>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    let name = route.metadata.name.as_deref().unwrap_or_default().to_string();
    let namespace = route.metadata.namespace.as_deref().unwrap_or_default().to_string();
    let key = NamespacedName { namespace: namespace.clone(), name: name.clone() };
    if route.metadata.deletion_timestamp.is_some() {
        super::remove_route(&ctx.store, &ctx.store.ai.routes, RouteKind::Ai, &key);
        return Ok(Action::await_change());
    }
    let issuer = route.spec.auth.as_ref().and_then(|a| a.jwt.as_ref()).and_then(|j| jwt_state(j, &namespace).ok()).map(|j| j.issuer).filter(|i| !i.is_empty());
    if let Some(issuer) = &issuer {
        super::jwt_auth_policy::refresh_key_sets(&ctx.store, &namespace, &[(issuer, None)]).await;
    }
    let (state, desired_conditions) = reconcile_inner(&route, &ctx.store)?;
    let resolved = desired_conditions.iter().any(|c| c.type_ == "ResolvedRefs" && c.status == "True");
    let programmed = desired_conditions.iter().any(|c| c.type_ == "Programmed" && c.status == "True");
    super::store_route(&ctx.store, &ctx.store.ai.routes, RouteKind::Ai, key, state);

    let current_conditions: Vec<Condition> = route.status.as_ref().map(|s| s.conditions.clone()).unwrap_or_default();
    let desired_status = json!({
        "apiVersion": "portus-gateway.dev/v1beta1",
        "kind": "AIRoute",
        "metadata": { "name": name, "namespace": namespace },
        "status": { "conditions": desired_conditions.iter().map(|c| json!({
            "type": c.type_,
            "status": c.status,
            "reason": c.reason,
            "message": c.message,
            "observedGeneration": c.observed_generation,
            "lastTransitionTime": c.last_transition_time.0.to_string(),
        })).collect::<Vec<_>>() }
    });
    let api: Api<AIRoute> = Api::namespaced(ctx.client.clone(), &namespace);
    if let Err(e) = status::patch_status_if_changed(&api, &name, desired_status, &current_conditions, &desired_conditions).await {
        log::warn!("failed to write AIRoute status for {namespace}/{name}: {e}; retrying");
        return Err(e.into());
    }
    let keys_due = issuer.as_deref().map(|i| super::jwt_auth_policy::next_refresh(&ctx.store, &namespace, &[(i, None)]));
    Ok(next_check(resolved, programmed, keys_due))
}

/// Providers are not Services, and route triggers do not follow data plane
/// acks, so no store event announces a provider arriving or the config
/// being applied: a route polls until it is resolved and programmed. A
/// route whose keys the controller fetches re-runs when they are due
/// (`keys_due`), to pick up rotated keys or retry a failed fetch.
fn next_check(resolved: bool, programmed: bool, keys_due: Option<std::time::Duration>) -> Action {
    match (resolved && programmed, keys_due) {
        (false, _) => Action::requeue(std::time::Duration::from_secs(15)),
        (true, Some(due)) => Action::requeue(due),
        (true, None) => Action::await_change(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_route_is_looked_at_again_until_the_data_plane_has_applied_it() {
        use kube::runtime::controller::Action;
        let due = crate::reconcilers::jwt_auth_policy::REFRESH_INTERVAL;
        assert_eq!(super::next_check(true, true, None), Action::await_change());
        assert_eq!(super::next_check(true, true, Some(due)), Action::requeue(due), "fetched keys are refreshed when due");
        assert_ne!(super::next_check(true, false, None), Action::await_change(), "resolved but not yet programmed: Programmed would stay False");
        assert_ne!(super::next_check(false, false, None), Action::await_change());
    }

    use super::*;
    use crate::ai_types::{AIProviderRef, AIRouteRule, AIRouteSpec};
    use crate::gateway_types::{HTTPPathMatchCRD, ParentReference};
    use crate::store::{AIProviderState, AllowedRoutesState, GatewayState, ListenerState};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    fn gateway(store: &ConfigStore) {
        store.gw.gateways.insert(
            NamespacedName { namespace: "llm".into(), name: "gw".into() },
            GatewayState {
                name: "gw".into(),
                namespace: "llm".into(),
                listeners: vec![ListenerState {
                    filters: Vec::new(),
                    name: "http".into(),
                    port: 80,
                    protocol: "HTTP".into(),
                    hostname: None,
                    accepted: true,
                    conflicted: false,
                    resolved_refs: true,
                    allowed_routes: AllowedRoutesState { namespaces_from: "Same".into(), namespace_selector: None, kinds: None },
                    tls_cert_refs: Vec::new(),
                    tls_mode: None,
                }],
                generation: 1,
                allowed_listener_namespaces_from: None,
                allowed_listener_match_labels: Vec::new(),
            },
        );
    }

    fn provider(store: &ConfigStore, name: &str) {
        store.ai.providers.insert(
            NamespacedName { namespace: "llm".into(), name: name.into() },
            AIProviderState {
                namespace: "llm".into(),
                name: name.into(),
                r#type: "anthropic".into(),
                tls: true,
                host: "api.anthropic.com".into(),
                port: 443,
                credential: None,
                session_affinity: false,
                members: Vec::new(),
                generation: 1,
            },
        );
    }

    fn route(rules: Vec<AIRouteRule>) -> AIRoute {
        AIRoute {
            metadata: ObjectMeta {
                name: Some("claude".into()),
                namespace: Some("llm".into()),
                generation: Some(3),
                ..Default::default()
            },
            spec: AIRouteSpec {
                parent_refs: vec![ParentReference { name: "gw".into(), ..Default::default() }],
                hostnames: vec!["llm.example.com".into()],
                auth: Some(crate::ai_types::AIRouteAuth { none: Some(Default::default()), ..Default::default() }),
                rules,
            },
            status: None,
        }
    }

    #[test]
    fn auth_jwt_is_normalised_onto_the_route_and_bad_issuers_are_reported() {
        use crate::ai_types::{AIJwtSpec, AIRouteAuth};
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        store.policies.issuer_keys.insert(
            "llm https://dex.example.com ".into(),
            crate::store::IssuerKeysState { issuer: "https://dex.example.com".into(), jwks_json: Some(r#"{"keys":[]}"#.into()), error: None, fetched_at: std::time::Instant::now(), failures: 0 },
        );
        let mut r = route(vec![rule(None, None, &["anthropic"])]);
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: Some(AIJwtSpec { issuer: "https://dex.example.com/".into(), identity_provider_ref: None, audience: "portus".into(), tenant_claim: None, tools_claim: Some("tools".into()), scopes: None, groups_claim: None, tools_by_group: None, tools: None }), on_behalf_of: None, none: None });
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(conditions[1].status, "True", "{}", conditions[1].message);
        assert_eq!(state.jwt, Some(AIJwtState { issuer: "https://dex.example.com".into(), identity_provider: None, audience: "portus".into(), tenant_claim: "groups".into(), tools_claim: Some("tools".into()), tools_any: false, scopes: "openid profile email groups".into(), groups_claim: "groups".into(), tools_by_group: Vec::new() }));
        // Group map: trimmed, sorted by group, empty tool names dropped.
        let mut map = std::collections::BTreeMap::new();
        map.insert("ops".to_string(), vec!["fleet_report".to_string(), " ".to_string()]);
        map.insert("eng".to_string(), vec!["github.*".to_string()]);
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: Some(AIJwtSpec { issuer: "https://dex.example.com".into(), identity_provider_ref: None, audience: "portus".into(), tenant_claim: None, tools_claim: None, scopes: None, groups_claim: Some("roles".into()), tools_by_group: Some(map), tools: None }), on_behalf_of: None, none: None });
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(conditions[1].status, "True", "{}", conditions[1].message);
        let j = state.jwt.unwrap();
        assert_eq!(j.groups_claim, "roles");
        assert_eq!(j.tools_by_group, vec![("eng".to_string(), vec!["github.*".to_string()]), ("ops".to_string(), vec!["fleet_report".to_string()])]);
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: Some(AIJwtSpec { issuer: "https://dex.example.com".into(), identity_provider_ref: None, audience: "portus".into(), tenant_claim: None, tools_claim: None, scopes: Some(vec!["openid".into(), "email".into(), "federated:id".into()]), groups_claim: None, tools_by_group: None, tools: None }), on_behalf_of: None, none: None });
        let (state, _) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(state.jwt.unwrap().scopes, "openid email federated:id");
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: Some(AIJwtSpec { issuer: "dex.example.com".into(), identity_provider_ref: None, audience: "portus".into(), tenant_claim: None, tools_claim: None, scopes: None, groups_claim: None, tools_by_group: None, tools: None }), on_behalf_of: None, none: None });
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!((conditions[1].status.as_str(), conditions[1].reason.as_str()), ("False", "InvalidAuthJwt"));
        assert!(conditions[1].message.contains("auth.jwt"), "{}", conditions[1].message);
        assert_eq!((state.jwt, state.api_keys), (Some(AIJwtState::default()), false), "a bad auth.jwt refuses every request, keys included");
        // R-11: no audience is a bad auth.jwt, not one that accepts any aud.
        r.spec.auth = Some(AIRouteAuth { jwt: Some(AIJwtSpec { issuer: "https://dex.example.com".into(), audience: " ".into(), ..Default::default() }), ..Default::default() });
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!((conditions[1].reason.as_str(), state.jwt), ("InvalidAuthJwt", Some(AIJwtState::default())), "{}", conditions[1].message);
    }

    /// R-10: a route is served only when `auth` names a credential or says
    /// `none: {}`; anything else is `Accepted: False, AuthRequired` and binds
    /// to no parent, so the compiler never serves it.
    #[test]
    fn an_ai_route_without_auth_is_not_served_unless_it_says_none() {
        use crate::ai_types::{AIAuthNoneSpec, AIRouteAuth};
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        let none = || Some(AIAuthNoneSpec {});
        let cases: [(&str, Option<AIRouteAuth>, bool); 5] = [
            ("no auth", None, false),
            ("auth: {}", Some(AIRouteAuth::default()), false),
            ("none with apiKeys", Some(AIRouteAuth { none: none(), api_keys: Some(Default::default()), ..Default::default() }), false),
            ("none", Some(AIRouteAuth { none: none(), ..Default::default() }), true),
            ("apiKeys", Some(AIRouteAuth { api_keys: Some(Default::default()), ..Default::default() }), true),
        ];
        for (name, auth, served) in cases {
            let mut r = route(vec![rule(None, None, &["anthropic"])]);
            r.spec.auth = auth;
            let (state, conditions) = reconcile_inner(&r, &store).unwrap();
            let accepted = (conditions[0].status.as_str(), conditions[0].reason.as_str());
            assert_eq!(accepted, if served { ("True", "Accepted") } else { ("False", "AuthRequired") }, "{name}: {}", conditions[0].message);
            assert_eq!(state.parent_refs.iter().any(|p| p.accepted), served, "{name}: bound to a parent");
        }
    }

    #[test]
    fn an_mcp_route_with_auth_jwt_names_its_tools_source_or_says_it_has_none() {
        use crate::ai_types::{AIJwtSpec, AIRouteAuth};
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        provider(&store, "tools");
        store.ai.providers.alter(&NamespacedName { namespace: "llm".into(), name: "tools".into() }, |_, mut p| {
            p.r#type = "mcp".into();
            p
        });
        let jwt = |f: &dyn Fn(&mut AIJwtSpec)| {
            let mut j = AIJwtSpec { issuer: "https://login.example.com".into(), audience: "portus".into(), ..Default::default() };
            f(&mut j);
            Some(AIRouteAuth { jwt: Some(j), ..Default::default() })
        };
        let grants = |provider: &str, auth: Option<AIRouteAuth>| {
            let mut r = route(vec![rule(None, None, &[provider])]);
            r.spec.auth = auth;
            let (_, conditions) = reconcile_inner(&r, &store).unwrap();
            conditions.into_iter().find(|c| c.type_ == "ToolGrants").map(|c| (c.status, c.reason, c.message))
        };
        let (status, reason, message) = grants("tools", jwt(&|_| {})).expect("an MCP route with auth.jwt reports its tools source");
        assert_eq!((status.as_str(), reason.as_str()), ("False", "NoToolSource"));
        assert_eq!(message, "auth.jwt names no tools source, so every tools/call is refused: set auth.jwt.toolsByGroup (tools per group), auth.jwt.toolsClaim (a token claim listing tools, such as scope) or auth.jwt.tools: Any (every authenticated caller may call every tool)");
        let eng: std::collections::BTreeMap<String, Vec<String>> = [("eng".to_string(), vec!["github.*".to_string()])].into_iter().collect();
        for named in [jwt(&|j| j.tools_claim = Some("scope".into())), jwt(&|j| j.tools = Some("Any".into())), jwt(&|j| j.tools_by_group = Some(eng.clone()))] {
            assert_eq!(grants("tools", named).map(|g| (g.0, g.1)), Some(("True".to_string(), "Named".to_string())));
        }
        let (status, reason, message) = grants("tools", jwt(&|j| j.tools_by_group = Some(Default::default()))).expect("reported");
        assert_eq!((status.as_str(), reason.as_str()), ("False", "EmptyToolsByGroup"));
        assert_eq!(message, "auth.jwt.toolsByGroup is empty, so it grants no tool and every tools/call is refused: list tools per group in auth.jwt.toolsByGroup, or set auth.jwt.tools: Any (every authenticated caller may call every tool)");
        assert_eq!(grants("anthropic", jwt(&|_| {})), None, "an LLM route calls no tools");
        assert_eq!(grants("tools", Some(AIRouteAuth { api_keys: Some(Default::default()), ..Default::default() })), None, "keys carry their own tool lists");
        let both = jwt(&|j| {
            j.tools = Some("Any".into());
            j.tools_claim = Some("scope".into());
        });
        let mut r = route(vec![rule(None, None, &["tools"])]);
        r.spec.auth = both;
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert!(conditions[1].message.contains("tools: Any grants every tool, so it cannot be combined with toolsClaim or toolsByGroup"), "{}", conditions[1].message);
        assert_eq!(state.jwt, Some(AIJwtState::default()), "an invalid auth.jwt names no issuer, so every token is refused");
    }

    #[test]
    fn a_ref_to_a_missing_identity_provider_lists_the_ones_that_exist() {
        use crate::ai_types::{AIJwtSpec, AIRouteAuth};
        use crate::idp_types::IdentityProviderRef;
        use crate::store::IdentityProviderState;
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        store.idp.providers.insert(NamespacedName { namespace: "portus".into(), name: "corp".into() }, IdentityProviderState { issuer: "https://login.example.com".into(), ..Default::default() });
        let mut r = route(vec![rule(None, None, &["anthropic"])]);
        let by_ref = |name: &str| Some(AIRouteAuth { jwt: Some(AIJwtSpec { identity_provider_ref: Some(IdentityProviderRef { name: name.into(), namespace: Some("portus".into()) }), audience: "portus".into(), ..Default::default() }), ..Default::default() });
        r.spec.auth = by_ref("portus-idp");
        let (_, conditions) = reconcile_inner(&r, &store).unwrap();
        let resolved = &conditions[1];
        assert_eq!((resolved.type_.as_str(), resolved.status.as_str(), resolved.reason.as_str()), ("ResolvedRefs", "False", "IdentityProviderNotFound"));
        assert_eq!(resolved.message, "auth.jwt: identityProviderRef names IdentityProvider portus/portus-idp, which does not exist or is not accepted; accepted IdentityProviders: portus/corp. The ref names an IdentityProvider object (kubectl get identityproviders -A), not the portus-idp Deployment");
        r.spec.auth = by_ref("corp");
        assert_eq!(reconcile_inner(&r, &store).unwrap().1[1].status, "True");
        // The IdentityProvider is deleted: the route's ResolvedRefs flips, and
        // the missing IdP's reason wins over another unresolved ref.
        assert!(crate::reconcilers::identity_provider::forget(&store, "portus", "corp"));
        let resolved = reconcile_inner(&r, &store).unwrap().1.remove(1);
        assert_eq!((resolved.status.as_str(), resolved.reason.as_str()), ("False", "IdentityProviderNotFound"));
        // As with an invalid auth.jwt, a missing IdentityProvider refuses keys too.
        r.spec.auth.as_mut().unwrap().api_keys = Some(Default::default());
        assert!(!reconcile_inner(&r, &store).unwrap().0.api_keys);
        r.spec.rules = vec![rule(None, None, &["anthropic", "gone"])];
        let resolved = reconcile_inner(&r, &store).unwrap().1.remove(1);
        assert_eq!((resolved.status.as_str(), resolved.reason.as_str()), ("False", "IdentityProviderNotFound"), "{}", resolved.message);
    }

    #[test]
    fn auth_jwt_names_exactly_one_of_issuer_and_identity_provider() {
        use crate::ai_types::AIJwtSpec;
        use crate::idp_types::IdentityProviderRef;
        let by_ref = AIJwtSpec { identity_provider_ref: Some(IdentityProviderRef { name: "login".into(), namespace: Some("portus".into()) }), audience: "portus".into(), ..Default::default() };
        let state = jwt_state(&by_ref, "apps").unwrap();
        assert_eq!((state.issuer.as_str(), state.identity_provider), ("", Some(NamespacedName { namespace: "portus".into(), name: "login".into() })));
        let same_ns = AIJwtSpec { identity_provider_ref: Some(IdentityProviderRef { name: "login".into(), namespace: None }), audience: "portus".into(), ..Default::default() };
        assert_eq!(jwt_state(&same_ns, "apps").unwrap().identity_provider.unwrap().namespace, "apps");
        let both = AIJwtSpec { issuer: "https://dex.example.com".into(), ..by_ref.clone() };
        assert!(jwt_state(&both, "apps").unwrap_err().contains("exactly one"));
        assert!(jwt_state(&AIJwtSpec::default(), "apps").unwrap_err().contains("exactly one"));
    }

    #[test]
    fn on_behalf_of_needs_trusted_keys_and_lands_lower_cased_on_the_route() {
        use crate::ai_types::{AIOnBehalfOfSpec, AIRouteAuth};
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        let mut r = route(vec![rule(None, None, &["anthropic"])]);
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: None, on_behalf_of: Some(AIOnBehalfOfSpec { header: Some("X-Acting-User".into()), trusted_keys: vec!["team-a/hub".into(), " ".into(), "orchestrator".into()] }), none: None });
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(conditions[1].status, "True", "{}", conditions[1].message);
        assert_eq!(state.on_behalf_of, Some(AIOnBehalfOfState { header: "x-acting-user".into(), trusted_keys: vec!["team-a/hub".into(), "orchestrator".into()] }));
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: None, on_behalf_of: Some(AIOnBehalfOfSpec { header: None, trusted_keys: vec!["hub".into()] }), none: None });
        let (state, _) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(state.on_behalf_of.unwrap().header, "x-portus-on-behalf-of", "default header");
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: None, on_behalf_of: Some(AIOnBehalfOfSpec { header: None, trusted_keys: vec![] }), none: None });
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(conditions[1].status, "False");
        assert!(conditions[1].message.contains("trustedKeys"), "{}", conditions[1].message);
        assert!(state.on_behalf_of.is_none(), "nobody is trusted by default");
        r.spec.auth = Some(AIRouteAuth { api_keys: Some(Default::default()), jwt: None, on_behalf_of: Some(AIOnBehalfOfSpec { header: Some("bad header".into()), trusted_keys: vec!["hub".into()] }), none: None });
        let (_, conditions) = reconcile_inner(&r, &store).unwrap();
        assert!(conditions[1].message.contains("header"), "{}", conditions[1].message);
    }

    #[test]
    fn trusted_keys_take_tenant_wildcards_and_labels_but_never_everyone() {
        for ok in ["hub", "team-a/hub", "team-a/*", "label:role=hub", "label:owner="] {
            assert!(trusted_key_form(ok).is_ok(), "{ok}");
        }
        for bad in ["*", "*/*", "*/hub", "/hub", "team-a/", "team-a/h*", "h*", "label:role", "label:=x", "a/b/c"] {
            assert!(trusted_key_form(bad).is_err(), "{bad}");
        }
        let spec = crate::ai_types::AIOnBehalfOfSpec { header: None, trusted_keys: vec!["team-a/*".into(), "*".into()] };
        assert!(on_behalf_of_state(&spec).unwrap_err().contains("\"*\""), "one bad entry fails the lot");
    }

    #[test]
    fn a_rule_url_rewrite_becomes_the_http_route_filter_and_bad_ones_are_reported() {
        use crate::ai_types::AIUrlRewrite;
        use crate::gateway_types::HTTPPathModifierCRD;
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        let mut good = rule(None, None, &["anthropic"]);
        good.url_rewrite = Some(AIUrlRewrite { path: Some(HTTPPathModifierCRD { modifier_type: Some("ReplaceFullPath".into()), replace_full_path: Some("/mcp".into()), replace_prefix_match: None }) });
        let mut prefix = rule(None, None, &["anthropic"]);
        prefix.url_rewrite = Some(AIUrlRewrite { path: Some(HTTPPathModifierCRD { modifier_type: Some("ReplacePrefixMatch".into()), replace_full_path: None, replace_prefix_match: Some("/".into()) }) });
        let (state, conditions) = reconcile_inner(&route(vec![good, prefix]), &store).unwrap();
        assert_eq!(conditions[1].status, "True", "{}", conditions[1].message);
        assert_eq!(state.rules[0].filters, vec![HTTPFilterState::URLRewrite { hostname: None, path: Some("/mcp".into()), path_type: Some("ReplaceFullPath".into()) }]);
        assert_eq!(state.rules[1].filters, vec![HTTPFilterState::URLRewrite { hostname: None, path: Some("/".into()), path_type: Some("ReplacePrefixMatch".into()) }]);
        let mut bad = rule(None, None, &["anthropic"]);
        bad.url_rewrite = Some(AIUrlRewrite { path: Some(HTTPPathModifierCRD { modifier_type: Some("ReplaceFullPath".into()), replace_full_path: Some("mcp".into()), replace_prefix_match: None }) });
        let mut missing = rule(None, None, &["anthropic"]);
        missing.url_rewrite = Some(AIUrlRewrite { path: Some(HTTPPathModifierCRD { modifier_type: Some("ReplacePrefixMatch".into()), replace_full_path: None, replace_prefix_match: None }) });
        let (state, conditions) = reconcile_inner(&route(vec![bad, missing]), &store).unwrap();
        assert_eq!(conditions[1].status, "False");
        assert!(conditions[1].message.contains("must start with /") && conditions[1].message.contains("replacePrefixMatch is required"), "{}", conditions[1].message);
        assert!(state.rules.iter().all(|r| r.filters.is_empty()));
    }

    fn rule(model: Option<AIStringMatch>, stream: Option<bool>, providers: &[&str]) -> AIRouteRule {
        AIRouteRule {
            matches: vec![AIRouteMatch {
                path: Some(HTTPPathMatchCRD { match_type: Some("PathPrefix".into()), value: Some("/v1/messages".into()) }),
                model,
                stream,
                method: None,
                tool: None,
                headers: Vec::new(),
            }],
            provider_refs: providers.iter().map(|p| AIProviderRef { name: p.to_string(), weight: None }).collect(),
            url_rewrite: None,
        }
    }

    #[test]
    fn body_matches_become_portus_body_header_matches_on_the_provider_service() {
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        let r = route(vec![
            rule(Some(AIStringMatch { match_type: Some("Prefix".into()), value: "claude-opus".into() }), Some(true), &["anthropic"]),
            rule(Some(AIStringMatch { match_type: None, value: "claude-haiku-4-5".into() }), None, &["anthropic"]),
        ]);
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert!(state.parent_refs[0].accepted);
        assert_eq!(conditions.iter().map(|c| (c.type_.as_str(), c.status.as_str())).collect::<Vec<_>>(), vec![("Accepted", "True"), ("ResolvedRefs", "True"), ("Programmed", "False")]);
        let first = &state.rules[0];
        assert_eq!(first.matches[0].path, Some(("/v1/messages".into(), "PathPrefix".into())));
        assert_eq!(
            first.matches[0].headers,
            vec![
                ("portus-body-model".into(), "^claude\\-opus".into(), "RegularExpression".into()),
                ("portus-body-stream".into(), "true".into(), "Exact".into()),
            ]
        );
        assert_eq!(first.backend_refs[0].name, "aiprovider/llm/anthropic");
        assert_eq!(first.backend_refs[0].port, 443);
        assert_eq!(state.rules[1].matches[0].headers, vec![("portus-body-model".into(), "claude-haiku-4-5".into(), "Exact".into())]);
    }

    #[test]
    fn unknown_providers_and_multiple_providers_fail_resolved_refs_but_keep_the_route() {
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        let r = route(vec![rule(None, None, &["nope"]), rule(None, None, &["anthropic", "anthropic"]), rule(None, None, &["anthropic"])]);
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(conditions[1].status, "False");
        assert_eq!(conditions[1].reason, "BackendNotFound");
        assert!(conditions[1].message.contains("llm/nope not found"), "{}", conditions[1].message);
        assert!(conditions[1].message.contains("one providerRef per rule"), "{}", conditions[1].message);
        assert!(state.rules[0].backend_refs.is_empty());
        assert!(state.rules[1].backend_refs.is_empty());
        assert_eq!(state.rules[2].backend_refs.len(), 1, "the good rule still routes");
    }

    #[test]
    fn mcp_method_and_tool_matches_become_body_header_matches_and_never_mix_with_model() {
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        let m = |method: Option<(&str, &str)>, tool: Option<(&str, &str)>, model: Option<&str>| AIRouteMatch {
            path: Some(HTTPPathMatchCRD { match_type: Some("PathPrefix".into()), value: Some("/mcp".into()) }),
            model: model.map(|v| AIStringMatch { match_type: None, value: v.into() }),
            stream: None,
            method: method.map(|(t, v)| AIStringMatch { match_type: Some(t.into()), value: v.into() }),
            tool: tool.map(|(t, v)| AIStringMatch { match_type: Some(t.into()), value: v.into() }),
            headers: Vec::new(),
        };
        let call = convert_match(&m(Some(("Exact", "tools/call")), Some(("Prefix", "github.")), None)).unwrap();
        assert_eq!(
            call.headers,
            vec![
                ("portus-body-method".into(), "tools/call".into(), "Exact".into()),
                ("portus-body-tool".into(), "^github\\.".into(), "RegularExpression".into()),
            ]
        );
        let list = convert_match(&m(Some(("Exact", "tools/list")), None, None)).unwrap();
        assert_eq!(list.headers, vec![("portus-body-method".into(), "tools/list".into(), "Exact".into())]);
        let mixed = convert_match(&m(Some(("Exact", "tools/call")), None, Some("claude-opus-5")));
        assert!(mixed.unwrap_err().contains("cannot combine"));
        let bad = convert_match(&m(None, Some(("RegularExpression", "(")), None));
        assert!(bad.unwrap_err().contains("tool regex"));

        // Through the reconciler the rule lands on the provider's Service like an LLM rule.
        let r = route(vec![AIRouteRule {
            matches: vec![m(Some(("Exact", "tools/call")), Some(("Exact", "github.search")), None)],
            provider_refs: vec![AIProviderRef { name: "anthropic".into(), weight: None }],
            url_rewrite: None,
        }]);
        let (state, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(conditions[1].status, "True", "{}", conditions[1].message);
        assert_eq!(state.rules[0].backend_refs[0].name, "aiprovider/llm/anthropic");
    }

    #[test]
    fn a_bad_model_regex_is_reported() {
        let store = ConfigStore::new();
        gateway(&store);
        provider(&store, "anthropic");
        let r = route(vec![rule(Some(AIStringMatch { match_type: Some("RegularExpression".into()), value: "(".into() }), None, &["anthropic"])]);
        let (_, conditions) = reconcile_inner(&r, &store).unwrap();
        assert_eq!(conditions[1].status, "False");
        assert!(conditions[1].message.contains("model regex"), "{}", conditions[1].message);
    }
}
