//! RequestFilter reconciler: the targets of Gateway listener filters'
//! `extensionRef` (GEP-5224).
//!
//! The spec is validated into [`RequestFilterState`] and kept in the store;
//! the compiler inlines it into every listener that names it, and Gateways
//! that name it re-run their status on [`Event::RequestFilter`]. A `jwt`
//! filter fetches its issuers' keys like a JWTAuthPolicy and re-runs every
//! five minutes to pick up rotated keys.

use std::sync::Arc;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use serde_json::json;

use super::jwt_auth_policy::{keys_condition, next_refresh, refresh_key_sets, sources, validate_jwt, REFRESH_INTERVAL};
use super::policy_common::{is_header_name, RESERVED_HEADERS};
use super::{ReconcileContext, ReconcileError};
use crate::policy_types::{RequestFilter, RequestFilterSpec};
use crate::status;
use crate::store::{ConfigStore, Event, NamespacedName, RequestFilterState};

/// The spec as the store keeps it; an invalid one says why.
pub fn validate(spec: &RequestFilterSpec) -> RequestFilterState {
    match (&spec.set_request_header, &spec.jwt) {
        (Some(set), None) => {
            let name = set.name.to_ascii_lowercase();
            if !is_header_name(&name) {
                return RequestFilterState::Invalid(format!("setRequestHeader: {:?} is not a valid header name", set.name));
            }
            if RESERVED_HEADERS.contains(&name.as_str()) {
                return RequestFilterState::Invalid(format!("setRequestHeader: the {name} header cannot be set"));
            }
            if set.value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return RequestFilterState::Invalid("setRequestHeader: the value has a control character".to_string());
            }
            RequestFilterState::SetHeader { name, value: set.value.clone() }
        }
        (None, Some(jwt)) => match validate_jwt(jwt) {
            Ok(providers) => RequestFilterState::Jwt(providers),
            Err(why) => RequestFilterState::Invalid(format!("jwt: {why}")),
        },
        _ => RequestFilterState::Invalid("exactly one of setRequestHeader and jwt must be set".to_string()),
    }
}

/// Store the filter; tell its Gateways when it changed. Returns the status.
pub fn reconcile_inner(filter: &RequestFilter, store: &ConfigStore) -> Result<Vec<Condition>, ReconcileError> {
    let name = filter.metadata.name.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = filter.metadata.namespace.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;
    let generation = filter.metadata.generation.unwrap_or(0);
    let key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let state = validate(&filter.spec);
    let mut conditions = vec![match &state {
        RequestFilterState::Invalid(why) => status::build_condition("Accepted", false, "Invalid", why, generation),
        _ => status::build_condition("Accepted", true, "Accepted", "RequestFilter accepted", generation),
    }];
    if let RequestFilterState::Jwt(providers) = &state {
        conditions.push(keys_condition(store, namespace, &sources(providers), generation));
    }
    if store.insert_and_notify(&store.policies.request_filters, key.clone(), state) {
        store.publish(Event::RequestFilter(key));
    }
    Ok(conditions)
}

/// Eviction hook: drop the filter and tell its Gateways.
pub fn forget(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    let key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let gone = store.remove_and_notify(&store.policies.request_filters, &key).is_some();
    if gone {
        store.publish(Event::RequestFilter(key));
    }
    gone
}

pub async fn reconcile_request_filter(filter: Arc<RequestFilter>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    let mut requeue = REFRESH_INTERVAL;
    if let (Some(Ok(providers)), Some(namespace)) = (filter.spec.jwt.as_ref().map(validate_jwt), filter.metadata.namespace.as_deref()) {
        refresh_key_sets(&ctx.store, namespace, &sources(&providers)).await;
        requeue = next_refresh(&ctx.store, namespace, &sources(&providers));
    }
    let desired_conditions = reconcile_inner(&filter, &ctx.store)?;
    let name = filter.metadata.name.as_deref().unwrap_or_default();
    let namespace = filter.metadata.namespace.as_deref().unwrap_or_default();
    let current_conditions: Vec<Condition> = filter.status.as_ref().map(|s| s.conditions.clone()).unwrap_or_default();
    let desired_status = json!({
        "apiVersion": "portus-gateway.dev/v1alpha1",
        "kind": "RequestFilter",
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
    let api: Api<RequestFilter> = Api::namespaced(ctx.client.clone(), namespace);
    if let Err(e) = status::patch_status_if_changed(&api, name, desired_status, &current_conditions, &desired_conditions).await {
        log::warn!("failed to write RequestFilter status for {namespace}/{name}: {e}; retrying");
        return Err(e.into());
    }
    Ok(if filter.spec.jwt.is_some() { Action::requeue(requeue) } else { Action::await_change() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_types::{ClaimToHeader, JwtProviderSpec, JwtSpec, SetRequestHeaderSpec};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    fn set(name: &str, value: &str) -> RequestFilterSpec {
        RequestFilterSpec { set_request_header: Some(SetRequestHeaderSpec { name: name.into(), value: value.into() }), jwt: None }
    }

    fn jwt(header: &str) -> RequestFilterSpec {
        RequestFilterSpec {
            set_request_header: None,
            jwt: Some(JwtSpec {
                providers: vec![JwtProviderSpec {
                    issuer: "https://dex.example.com".into(),
                    audiences: vec!["api".into()],
                    claim_to_headers: vec![ClaimToHeader { claim: "tenant".into(), header: header.into() }],
                    ..Default::default()
                }],
            }),
        }
    }

    #[test]
    fn a_header_filter_is_lowercased_and_may_not_touch_reserved_headers() {
        assert_eq!(validate(&set("X-Env", "canary")), RequestFilterState::SetHeader { name: "x-env".into(), value: "canary".into() });
        for bad in [set("Host", "evil"), set("bad name", "v"), set("x-env", "a\r\nb"), RequestFilterSpec::default()] {
            assert!(matches!(validate(&bad), RequestFilterState::Invalid(_)), "{bad:?}");
        }
        let both = RequestFilterSpec { jwt: jwt("x-tenant").jwt, ..set("x-env", "v") };
        assert!(matches!(validate(&both), RequestFilterState::Invalid(m) if m.contains("exactly one")));
    }

    #[test]
    fn a_jwt_filter_validates_like_a_jwt_policy() {
        assert!(matches!(validate(&jwt("x-tenant")), RequestFilterState::Jwt(p) if p[0].claim_to_headers == vec![("tenant".to_string(), "x-tenant".to_string())]));
        assert!(matches!(validate(&jwt("host")), RequestFilterState::Invalid(m) if m.starts_with("jwt: ")), "claims never write Host");
    }

    #[test]
    fn a_change_is_published_once_and_removal_too() {
        let store = ConfigStore::new();
        let mut events = store.events.subscribe();
        let filter = RequestFilter {
            metadata: ObjectMeta { name: Some("env".into()), namespace: Some("apps".into()), generation: Some(1), ..Default::default() },
            spec: set("x-env", "canary"),
            status: None,
        };
        let conditions = reconcile_inner(&filter, &store).unwrap();
        assert_eq!(conditions[0].status, "True");
        let key = NamespacedName { namespace: "apps".into(), name: "env".into() };
        assert!(matches!(events.try_recv(), Ok(Event::RequestFilter(k)) if k == key));
        reconcile_inner(&filter, &store).unwrap();
        assert!(events.try_recv().is_err(), "an unchanged filter does not fan out");
        assert!(forget(&store, "apps", "env"));
        assert!(matches!(events.try_recv(), Ok(Event::RequestFilter(k)) if k == key));
        assert!(store.policies.request_filters.is_empty());
    }
}
