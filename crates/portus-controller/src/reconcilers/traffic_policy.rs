//! TrafficPolicy reconciler: validates the policy, keeps it in the store for
//! the compiler, and reports GEP-713 status per Gateway.
//!
//! Conflicts are not stored: the oldest TrafficPolicy on a target wins there
//! ([`ConfigStore::traffic_policy_winners`]), so a policy's acceptance on each
//! target is derived on every reconcile, as the compiler derives it.

use super::identity_provider::parse_gateway_duration;
use super::policy_status::{self, TargetStatus};
use super::{ReconcileContext, ReconcileError};
use crate::policy_types::{PolicyTargetRef, TrafficPolicy, TrafficPolicySpec};
use crate::status;
use crate::store::{
    ConfigStore, Event, NamespacedName, PolicyTargetKey, TrafficCorsState, TrafficPolicyState, TrafficRateLimitState,
    TrafficRetryState, TrafficTimeoutsState,
};
use kube::api::Api;
use kube::runtime::controller::Action;
use std::sync::Arc;

pub const KIND: &str = "TrafficPolicy";

/// The most retries a policy may ask for.
const MAX_ATTEMPTS: u32 = 10;

/// The group each target kind lives in.
fn target_group(kind: &str) -> Option<&'static str> {
    match kind {
        "Gateway" | "HTTPRoute" | "GRPCRoute" => Some("gateway.networking.k8s.io"),
        "AIRoute" => Some("portus-gateway.dev"),
        _ => None,
    }
}

fn target_key(namespace: &str, t: &PolicyTargetRef) -> PolicyTargetKey {
    PolicyTargetKey {
        group: t.group.clone(),
        kind: t.kind.clone(),
        namespace: namespace.to_string(),
        name: t.name.clone(),
        section_name: t.section_name.clone(),
    }
}

fn duration_ms(field: &str, value: &Option<String>) -> Result<u64, String> {
    match value {
        None => Ok(0),
        Some(s) => parse_gateway_duration(s)
            .filter(|ms| *ms > 0)
            .ok_or_else(|| format!("timeouts.{field} {s:?} is not a Gateway API duration such as 10s or 500ms")),
    }
}

/// The policy as the compiler applies it, or why it cannot be.
pub fn validate(namespace: &str, spec: &TrafficPolicySpec) -> Result<TrafficPolicyStateParts, String> {
    if spec.target_refs.is_empty() {
        return Err("targetRefs must name at least one target".into());
    }
    for t in &spec.target_refs {
        match target_group(&t.kind) {
            None => return Err(format!("targetRefs: kind {} cannot be targeted; use Gateway, HTTPRoute, GRPCRoute or AIRoute", t.kind)),
            Some(group) if t.group != group => {
                return Err(format!("targetRefs: {} {} must have group {group}, not {:?}", t.kind, t.name, t.group));
            }
            Some(_) => {}
        }
    }
    if spec.timeouts.is_none() && spec.retry.is_none() && spec.cors.is_none() && spec.rate_limit.is_none() {
        return Err("set at least one of timeouts, retry, cors and rateLimit".into());
    }
    let timeouts = match &spec.timeouts {
        None => None,
        Some(t) => {
            let parsed = TrafficTimeoutsState {
                request_ms: duration_ms("request", &t.request)?,
                backend_request_ms: duration_ms("backendRequest", &t.backend_request)?,
                connect_ms: duration_ms("connect", &t.connect)?,
            };
            if parsed == TrafficTimeoutsState::default() {
                return Err("timeouts sets none of request, backendRequest and connect".into());
            }
            if parsed.request_ms > 0 && parsed.backend_request_ms > parsed.request_ms {
                return Err("timeouts.backendRequest must not be longer than timeouts.request".into());
            }
            Some(parsed)
        }
    };
    let retry = match &spec.retry {
        None => None,
        Some(r) => {
            if r.attempts > MAX_ATTEMPTS {
                return Err(format!("retry.attempts {} is more than {MAX_ATTEMPTS}", r.attempts));
            }
            if let Some(code) = r.codes.iter().find(|c| !(400..=599).contains(*c)) {
                return Err(format!("retry.codes: {code} is not between 400 and 599"));
            }
            Some(TrafficRetryState { attempts: r.attempts, codes: r.codes.iter().map(|c| u32::from(*c)).collect() })
        }
    };
    let rate_limit = match &spec.rate_limit {
        None => None,
        Some(r) if r.requests_per_second == 0 => return Err("rateLimit.requestsPerSecond must be at least 1".into()),
        Some(r) => Some(TrafficRateLimitState { requests_per_second: r.requests_per_second, per_client: r.per_client }),
    };
    let cors = spec.cors.as_ref().map(|c| TrafficCorsState {
        allow_origins: c.allow_origins.clone(),
        allow_methods: c.allow_methods.clone(),
        allow_headers: c.allow_headers.clone(),
        expose_headers: c.expose_headers.clone(),
        allow_credentials: c.allow_credentials.unwrap_or(false),
        max_age: c.max_age.unwrap_or(0),
    });
    let targets = spec.target_refs.iter().map(|t| target_key(namespace, t)).collect();
    Ok(TrafficPolicyStateParts { targets, timeouts, retry, cors, rate_limit })
}

/// What [`validate`] derives from a spec; the store adds the metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct TrafficPolicyStateParts {
    pub targets: Vec<PolicyTargetKey>,
    pub timeouts: Option<TrafficTimeoutsState>,
    pub retry: Option<TrafficRetryState>,
    pub cors: Option<TrafficCorsState>,
    pub rate_limit: Option<TrafficRateLimitState>,
}

/// Publish one [`Event::Policy`] per target `state` names, so the siblings on
/// each re-evaluate who wins.
fn publish_targets(store: &ConfigStore, key: &NamespacedName, state: Option<&TrafficPolicyState>) {
    for target in state.map(|s| s.targets.clone()).unwrap_or_default() {
        store.publish(Event::Policy { kind: KIND, key: key.clone(), target });
    }
}

/// Store or drop the policy and return its conditions per target. Publishes
/// for the old and the new targets when what the compiler reads changed.
pub fn reconcile_inner(policy: &TrafficPolicy, store: &ConfigStore) -> Result<Vec<TargetStatus>, ReconcileError> {
    let name = policy.metadata.name.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.name".into()))?;
    let namespace =
        policy.metadata.namespace.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".into()))?;
    let generation = policy.metadata.generation.unwrap_or(0);
    let key = NamespacedName { namespace: namespace.into(), name: name.into() };
    let before = store.policies.traffic_policies.get(&key).map(|s| s.clone());

    let validated = validate(namespace, &policy.spec);
    let after = validated.as_ref().ok().map(|p| TrafficPolicyState {
        targets: p.targets.clone(),
        timeouts: p.timeouts.clone(),
        retry: p.retry.clone(),
        cors: p.cors.clone(),
        rate_limit: p.rate_limit.clone(),
        generation,
        creation_timestamp: policy.metadata.creation_timestamp.clone(),
    });
    if before != after {
        match &after {
            Some(state) => {
                store.policies.traffic_policies.insert(key.clone(), state.clone());
                store.notify_change();
            }
            None => {
                store.remove_and_notify(&store.policies.traffic_policies, &key);
            }
        }
        publish_targets(store, &key, before.as_ref());
        publish_targets(store, &key, after.as_ref());
    }

    let targets: Vec<PolicyTargetKey> = policy.spec.target_refs.iter().map(|t| target_key(namespace, t)).collect();
    let statuses = match validated {
        Err(why) => targets
            .into_iter()
            .map(|target| TargetStatus { target, conditions: vec![status::build_condition("Accepted", false, "Invalid", &why, generation)] })
            .collect(),
        Ok(_) => {
            let winners = store.traffic_policy_winners();
            targets
                .into_iter()
                .map(|target| {
                    let accepted = match winners.get(&target) {
                        Some(winner) if *winner != key => {
                            status::build_condition("Accepted", false, "Conflicted", &format!("Older {KIND} {winner} takes precedence"), generation)
                        }
                        _ => status::build_condition("Accepted", true, "Accepted", "Policy accepted", generation),
                    };
                    TargetStatus { target, conditions: vec![accepted] }
                })
                .collect()
        }
    };
    Ok(statuses)
}

/// Drop a deleted TrafficPolicy and wake its siblings. Returns whether it was stored.
pub fn forget(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    let key = NamespacedName { namespace: namespace.into(), name: name.into() };
    match store.remove_and_notify(&store.policies.traffic_policies, &key) {
        Some((_, gone)) => {
            publish_targets(store, &key, Some(&gone));
            true
        }
        None => false,
    }
}

pub async fn reconcile_traffic_policy(policy: Arc<TrafficPolicy>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    let targets = reconcile_inner(&policy, &ctx.store)?;
    let name = policy.metadata.name.as_deref().unwrap_or_default();
    let namespace = policy.metadata.namespace.as_deref().unwrap_or_default();
    let generation = policy.metadata.generation.unwrap_or(0);
    let ours = policy_status::ancestors(&ctx.store, &targets, generation);
    let existing = policy.status.as_ref().map_or(&[][..], |s| &s.ancestors[..]);
    let api: Api<TrafficPolicy> = Api::namespaced(ctx.client.clone(), namespace);
    if let Err(e) = policy_status::write(&api, name, existing, ours).await {
        log::warn!("failed to write {KIND} status for {namespace}/{name}: {e}; retrying");
        return Err(e.into());
    }
    // Siblings, targets and data plane acks re-run this policy through the
    // store's events (`triggers::traffic_policies_for`).
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_types::CORSFilterCRD;
    use crate::policy_types::{RateLimitSpec, TrafficRetry, TrafficTimeouts};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};

    fn route_ref(name: &str) -> PolicyTargetRef {
        PolicyTargetRef { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), name: name.into(), section_name: None }
    }

    fn policy(name: &str, created: i64, spec: TrafficPolicySpec) -> TrafficPolicy {
        TrafficPolicy {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some("apps".into()),
                generation: Some(1),
                creation_timestamp: Some(Time(k8s_openapi::jiff::Timestamp::from_second(created).unwrap())),
                ..Default::default()
            },
            spec,
            status: None,
        }
    }

    fn timeouts_on(targets: Vec<PolicyTargetRef>, request: &str) -> TrafficPolicySpec {
        TrafficPolicySpec {
            target_refs: targets,
            timeouts: Some(TrafficTimeouts { request: Some(request.into()), ..Default::default() }),
            ..Default::default()
        }
    }

    fn accepted(s: &TargetStatus) -> (&str, &str) {
        (s.conditions[0].status.as_str(), s.conditions[0].reason.as_str())
    }

    #[test]
    fn every_member_is_validated_into_what_the_compiler_applies() {
        let spec = TrafficPolicySpec {
            target_refs: vec![route_ref("web")],
            timeouts: Some(TrafficTimeouts { request: Some("1m30s".into()), backend_request: Some("500ms".into()), connect: Some("2s".into()) }),
            retry: Some(TrafficRetry { attempts: 3, codes: vec![502, 503] }),
            cors: Some(CORSFilterCRD { allow_origins: vec!["https://a.example".into()], allow_credentials: Some(true), max_age: Some(600), ..Default::default() }),
            rate_limit: Some(RateLimitSpec { requests_per_second: 50, per_client: true }),
        };
        let parts = validate("apps", &spec).expect("valid");
        assert_eq!(parts.timeouts, Some(TrafficTimeoutsState { request_ms: 90_000, backend_request_ms: 500, connect_ms: 2_000 }));
        assert_eq!(parts.retry, Some(TrafficRetryState { attempts: 3, codes: vec![502, 503] }));
        let cors = parts.cors.expect("cors");
        assert_eq!((cors.allow_origins, cors.allow_credentials, cors.max_age), (vec!["https://a.example".to_string()], true, 600));
        assert_eq!(parts.rate_limit, Some(TrafficRateLimitState { requests_per_second: 50, per_client: true }));
        assert_eq!(parts.targets[0].namespace, "apps", "targets live in the policy's namespace");
    }

    /// The example in docs/policies.md is what users copy: it must parse as
    /// a TrafficPolicy and pass validation, every member set.
    #[test]
    fn the_documented_example_is_a_valid_traffic_policy() {
        let doc = include_str!("../../../../docs/policies.md");
        let section = &doc[doc.find("## TrafficPolicy").expect("section")..];
        let yaml = section.split("```yaml\n").nth(1).and_then(|b| b.split("```").next()).expect("yaml block");
        let policy: TrafficPolicy = serde_saphyr::from_str(yaml).expect("parses as a TrafficPolicy");
        let parts = validate("apps", &policy.spec).expect("valid");
        assert_eq!(parts.targets.len(), 2);
        assert_eq!(parts.timeouts, Some(TrafficTimeoutsState { request_ms: 30_000, backend_request_ms: 10_000, connect_ms: 2_000 }));
        assert_eq!(parts.retry, Some(TrafficRetryState { attempts: 2, codes: vec![502, 503] }));
        assert_eq!(parts.cors.map(|c| c.max_age), Some(600));
        assert_eq!(parts.rate_limit, Some(TrafficRateLimitState { requests_per_second: 100, per_client: true }));
    }

    #[test]
    fn invalid_policies_are_refused_with_the_reason() {
        let cases: Vec<(TrafficPolicySpec, &str)> = vec![
            (TrafficPolicySpec { target_refs: vec![], ..timeouts_on(vec![], "1s") }, "at least one target"),
            (TrafficPolicySpec { target_refs: vec![route_ref("web")], ..Default::default() }, "at least one of"),
            (timeouts_on(vec![PolicyTargetRef { kind: "Service".into(), ..route_ref("svc") }], "1s"), "cannot be targeted"),
            (timeouts_on(vec![PolicyTargetRef { group: "portus-gateway.dev".into(), ..route_ref("web") }], "1s"), "must have group"),
            (timeouts_on(vec![PolicyTargetRef { kind: "AIRoute".into(), ..route_ref("ai") }], "1s"), "must have group portus-gateway.dev"),
            (timeouts_on(vec![route_ref("web")], "ten seconds"), "not a Gateway API duration"),
            (timeouts_on(vec![route_ref("web")], "0s"), "not a Gateway API duration"),
            (
                TrafficPolicySpec { timeouts: Some(TrafficTimeouts::default()), ..timeouts_on(vec![route_ref("web")], "1s") },
                "sets none of",
            ),
            (
                TrafficPolicySpec {
                    timeouts: Some(TrafficTimeouts { request: Some("1s".into()), backend_request: Some("2s".into()), connect: None }),
                    ..timeouts_on(vec![route_ref("web")], "1s")
                },
                "must not be longer",
            ),
            (
                TrafficPolicySpec { retry: Some(TrafficRetry { attempts: 11, codes: vec![] }), timeouts: None, ..timeouts_on(vec![route_ref("web")], "1s") },
                "more than 10",
            ),
            (
                TrafficPolicySpec { retry: Some(TrafficRetry { attempts: 1, codes: vec![200] }), timeouts: None, ..timeouts_on(vec![route_ref("web")], "1s") },
                "between 400 and 599",
            ),
            (
                TrafficPolicySpec {
                    rate_limit: Some(RateLimitSpec { requests_per_second: 0, per_client: false }),
                    timeouts: None,
                    ..timeouts_on(vec![route_ref("web")], "1s")
                },
                "at least 1",
            ),
        ];
        for (spec, why) in cases {
            let err = validate("apps", &spec).expect_err(why);
            assert!(err.contains(why), "{err:?} should say {why:?}");
        }
        let ai = timeouts_on(vec![PolicyTargetRef { group: "portus-gateway.dev".into(), kind: "AIRoute".into(), name: "ai".into(), section_name: None }], "1s");
        assert!(validate("apps", &ai).is_ok(), "AIRoutes are targeted in their own group");
    }

    #[test]
    fn an_invalid_policy_is_kept_out_of_the_store_and_reports_invalid_on_each_target() {
        let store = ConfigStore::new();
        let p = policy("bad", 100, timeouts_on(vec![route_ref("a"), route_ref("b")], "soon"));
        let out = reconcile_inner(&p, &store).unwrap();
        assert!(store.policies.traffic_policies.is_empty());
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|t| accepted(t) == ("False", "Invalid")));
    }

    #[test]
    fn the_oldest_policy_wins_each_target_and_a_policy_can_win_one_and_lose_another() {
        let store = ConfigStore::new();
        let old = policy("old", 100, timeouts_on(vec![route_ref("a")], "1s"));
        let new = policy("new", 200, timeouts_on(vec![route_ref("a"), route_ref("b")], "2s"));
        reconcile_inner(&old, &store).unwrap();
        let out = reconcile_inner(&new, &store).unwrap();
        assert_eq!(accepted(&out[0]), ("False", "Conflicted"));
        assert!(out[0].conditions[0].message.contains("apps/old"), "{}", out[0].conditions[0].message);
        assert_eq!(accepted(&out[1]), ("True", "Accepted"), "nobody else targets b");
        let out = reconcile_inner(&old, &store).unwrap();
        assert_eq!(accepted(&out[0]), ("True", "Accepted"));

        assert!(forget(&store, "apps", "old"));
        let out = reconcile_inner(&new, &store).unwrap();
        assert_eq!(accepted(&out[0]), ("True", "Accepted"), "the older one is gone");
        assert!(!forget(&store, "apps", "old"), "already gone");
    }

    #[test]
    fn a_change_wakes_the_siblings_on_the_old_and_the_new_targets_and_a_repeat_wakes_nobody() {
        let store = ConfigStore::new();
        let mut events = store.events.subscribe();
        let p = policy("p", 100, timeouts_on(vec![route_ref("a")], "1s"));
        reconcile_inner(&p, &store).unwrap();
        let first = events.try_recv().unwrap();
        assert!(matches!(&first, Event::Policy { kind: KIND, target, .. } if target.name == "a"), "{first:?}");
        reconcile_inner(&p, &store).unwrap();
        assert!(events.try_recv().is_err(), "unchanged: no event");

        let moved = policy("p", 100, timeouts_on(vec![route_ref("b")], "1s"));
        reconcile_inner(&moved, &store).unwrap();
        let names: Vec<String> = std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|e| match e {
                Event::Policy { target, .. } => Some(target.name),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec!["a".to_string(), "b".to_string()], "the old target's siblings, then the new one's");
    }

    #[test]
    fn turning_invalid_removes_the_policy_from_what_the_compiler_reads() {
        let store = ConfigStore::new();
        reconcile_inner(&policy("p", 100, timeouts_on(vec![route_ref("a")], "1s")), &store).unwrap();
        assert_eq!(store.policies.traffic_policies.len(), 1);
        reconcile_inner(&policy("p", 100, timeouts_on(vec![route_ref("a")], "nope")), &store).unwrap();
        assert!(store.policies.traffic_policies.is_empty());
    }
}
