//! RequestBodySizeLimitPolicy reconciler.

use super::policy_common::{find_winner_key, resolve_conflicts};
use super::{ReconcileContext, ReconcileError};
use crate::policy_types::RequestBodySizeLimitPolicy;
use crate::status;
use crate::store::{ConfigStore, NamespacedName, PolicyTargetKey, RequestBodySizeLimitPolicyState};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use std::sync::Arc;

pub fn reconcile_inner(
    policy: &RequestBodySizeLimitPolicy,
    store: &ConfigStore,
) -> Result<Vec<Condition>, ReconcileError> {
    let name = policy
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace = policy
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;
    let generation = policy.metadata.generation.unwrap_or(0);
    let creation_ts = policy.metadata.creation_timestamp.clone();

    let target_ref = &policy.spec.target_ref;
    let target = PolicyTargetKey {
        group: target_ref.group.clone(),
        kind: target_ref.kind.clone(),
        namespace: namespace.to_string(),
        name: target_ref.name.clone(),
        section_name: target_ref.section_name.clone(),
    };

    let my_key = NamespacedName {
        namespace: namespace.to_string(),
        name: name.to_string(),
    };

    let state = RequestBodySizeLimitPolicyState {
        target: target.clone(),
        max_bytes: policy.spec.max_bytes,
        generation,
        creation_timestamp: creation_ts.clone(),
        accepted: true,
    };

    store.policies.request_body_size_limit_policies.insert(my_key.clone(), state);
    resolve_conflicts(&my_key, &target, &store.policies.request_body_size_limit_policies);

    let accepted = store
        .policies.request_body_size_limit_policies
        .get(&my_key)
        .map(|s| s.accepted)
        .unwrap_or(false);

    store.notify_change();

    let mut conditions = Vec::new();

    if accepted {
        conditions.push(status::build_condition(
            "Accepted",
            true,
            "Accepted",
            "Policy accepted",
            generation,
        ));
    } else {
        let winner_msg = find_winner_key(&target, &my_key, &store.policies.request_body_size_limit_policies)
            .map(|k| format!("Older RequestBodySizeLimitPolicy {} takes precedence", k))
            .unwrap_or_else(|| "Conflicted with another policy".to_string());
        conditions.push(status::build_condition(
            "Accepted",
            false,
            "Conflicted",
            &winner_msg,
            generation,
        ));
    }


    Ok(conditions)
}

pub async fn reconcile_request_body_size_limit_policy(
    policy: Arc<RequestBodySizeLimitPolicy>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let desired_conditions = super::policy_common::reconcile_publishing(
        &ctx.store,
        &ctx.store.policies.request_body_size_limit_policies,
        "RequestBodySizeLimitPolicy",
        &policy.metadata,
        || reconcile_inner(&policy, &ctx.store),
    )?;

    let name = policy.metadata.name.as_deref().unwrap_or_default();
    let namespace = policy.metadata.namespace.as_deref().unwrap_or_default();

    let api: Api<RequestBodySizeLimitPolicy> = Api::namespaced(ctx.client.clone(), namespace);
    if let Err(e) = super::policy_status::write_single(&ctx.store, &api, policy.as_ref(), desired_conditions).await {
        log::warn!("failed to write RequestBodySizeLimitPolicy status for {namespace}/{name}: {e}; retrying");
        return Err(e.into());
    }

    // Siblings on the same target and data plane acks re-run this policy
    // through the store's events.
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_types::{PolicyTargetRef, RequestBodySizeLimitPolicySpec};
    use crate::store::ConfigStore;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};

    fn make_policy(name: &str, ns: &str, target_name: &str, max_bytes: u64) -> RequestBodySizeLimitPolicy {
        RequestBodySizeLimitPolicy {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: RequestBodySizeLimitPolicySpec {
                target_ref: PolicyTargetRef {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    name: target_name.to_string(),
                    section_name: None,
                },
                max_bytes,
            },
            status: None,
        }
    }

    #[test]
    fn reconcile_publishing_publishes_on_change_only() {
        use crate::reconcilers::policy_common::reconcile_publishing;
        use crate::store::Event;
        let store = ConfigStore::new();
        let mut events = store.events.subscribe();
        let policy = make_policy("p1", "default", "my-route", 1024);
        let run = |store: &ConfigStore, policy: &RequestBodySizeLimitPolicy| {
            reconcile_publishing(store, &store.policies.request_body_size_limit_policies, "RequestBodySizeLimitPolicy", &policy.metadata, || {
                reconcile_inner(policy, store)
            })
            .unwrap()
        };
        run(&store, &policy);
        match events.try_recv().unwrap() {
            Event::Policy { kind: "RequestBodySizeLimitPolicy", key, target } => {
                assert_eq!(key.name, "p1");
                assert_eq!(target.name, "my-route");
            }
            other => panic!("unexpected event {other:?}"),
        }
        // Same policy again: same state, no event (siblings would otherwise
        // re-trigger each other without end).
        run(&store, &policy);
        assert!(events.try_recv().is_err());
        // A sibling on the same target changes the conflict outcome: it publishes.
        let mut newer = make_policy("p2", "default", "my-route", 2048);
        newer.metadata.creation_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
        run(&store, &newer);
        assert!(matches!(events.try_recv().unwrap(), Event::Policy { key, .. } if key.name == "p2"));
    }

    #[test]
    fn test_single_policy_accepted() {
        let store = ConfigStore::new();
        let policy = make_policy("bsl1", "default", "my-route", 1_048_576);
        let conditions = reconcile_inner(&policy, &store).unwrap();

        assert_eq!(conditions[0].type_, "Accepted");
        assert_eq!(conditions[0].status, "True");
    }

    #[test]
    fn test_different_targets_no_conflict() {
        let store = ConfigStore::new();
        let p1 = make_policy("bsl1", "default", "route-a", 1_048_576);
        let p2 = make_policy("bsl2", "default", "route-b", 2_097_152);

        let c1 = reconcile_inner(&p1, &store).unwrap();
        let c2 = reconcile_inner(&p2, &store).unwrap();

        assert_eq!(c1[0].status, "True");
        assert_eq!(c2[0].status, "True");
    }

    #[test]
    fn test_conflict_older_wins() {
        let store = ConfigStore::new();
        let older_ts = Time(k8s_openapi::jiff::Timestamp::from_second(1000).unwrap());
        let newer_ts = Time(k8s_openapi::jiff::Timestamp::from_second(2000).unwrap());

        let mut older = make_policy("bsl-old", "default", "my-route", 1_048_576);
        older.metadata.creation_timestamp = Some(older_ts);
        let mut newer = make_policy("bsl-new", "default", "my-route", 2_097_152);
        newer.metadata.creation_timestamp = Some(newer_ts);

        let conds1 = reconcile_inner(&older, &store).unwrap();
        assert_eq!(conds1[0].status, "True");

        let conds2 = reconcile_inner(&newer, &store).unwrap();
        assert_eq!(conds2[0].type_, "Accepted");
        assert_eq!(conds2[0].status, "False");
        assert_eq!(conds2[0].reason, "Conflicted");

        let old_key = NamespacedName {
            namespace: "default".to_string(),
            name: "bsl-old".to_string(),
        };
        let new_key = NamespacedName {
            namespace: "default".to_string(),
            name: "bsl-new".to_string(),
        };
        assert!(store.policies.request_body_size_limit_policies.get(&old_key).unwrap().accepted);
        assert!(!store.policies.request_body_size_limit_policies.get(&new_key).unwrap().accepted);
    }
}
