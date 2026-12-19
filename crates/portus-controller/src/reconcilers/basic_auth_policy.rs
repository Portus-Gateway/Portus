//! BasicAuthPolicy reconciler.
//!
//! Resolves conflicts (oldest-timestamp-wins), stores state in ConfigStore
//! and writes status. A Secret that is missing, or in another namespace
//! without a ReferenceGrant, does not detach the policy: the route refuses
//! every request (401) and `ResolvedRefs` says why. The compiler re-checks
//! the Secret and the grant on every compile.

use super::policy_common::{find_winner_key, resolve_conflicts, secret_condition};
use super::{ReconcileContext, ReconcileError};
use crate::policy_types::BasicAuthPolicy;
use crate::status;
use crate::store::{BasicAuthPolicyState, ConfigStore, NamespacedName, PolicyTargetKey};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use std::sync::Arc;

/// Core reconciliation logic (pure store manipulation, no async I/O).
///
/// The policy is attached whether or not its Secret resolves; only losing a
/// conflict detaches it. `ResolvedRefs` reports a missing or ungranted Secret.
pub fn reconcile_inner(
    policy: &BasicAuthPolicy,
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

    let secret_name = &policy.spec.basic_auth.secret_ref.name;
    let secret_ns = policy
        .spec
        .basic_auth
        .secret_ref
        .namespace
        .as_deref()
        .unwrap_or(namespace);
    let realm = policy
        .spec
        .basic_auth
        .realm
        .as_deref()
        .unwrap_or("Restricted");

    // An unresolved Secret leaves the policy attached: its routes refuse
    // every request rather than serve unauthenticated.
    let state = BasicAuthPolicyState {
        target: target.clone(),
        secret_namespace: secret_ns.to_string(),
        secret_name: secret_name.to_string(),
        realm: realm.to_string(),
        generation,
        creation_timestamp: creation_ts,
        accepted: true,
    };
    store.policies.basic_auth_policies.insert(my_key.clone(), state);
    resolve_conflicts(&my_key, &target, &store.policies.basic_auth_policies);
    let accepted = store.policies.basic_auth_policies.get(&my_key).is_some_and(|s| s.accepted);
    let accepted_condition = if accepted {
        status::build_condition("Accepted", true, "Accepted", "Policy accepted", generation)
    } else {
        let winner = find_winner_key(&target, &my_key, &store.policies.basic_auth_policies)
            .map(|k| format!("Older BasicAuthPolicy {k} takes precedence"))
            .unwrap_or_else(|| "Conflicted with another policy".to_string());
        status::build_condition("Accepted", false, "Conflicted", &winner, generation)
    };
    store.notify_change();
    Ok(vec![accepted_condition, secret_condition(store, "BasicAuthPolicy", namespace, secret_ns, secret_name, generation)])
}

/// Main reconcile function for BasicAuthPolicy resources.
pub async fn reconcile_basic_auth_policy(
    policy: Arc<BasicAuthPolicy>,
    ctx: Arc<ReconcileContext>,
) -> Result<Action, ReconcileError> {
    let secret = &policy.spec.basic_auth.secret_ref;
    let policy_ns = policy.metadata.namespace.as_deref().unwrap_or_default();
    super::referenced::ensure::<k8s_openapi::api::core::v1::Secret>(&ctx.client, &ctx.store, secret.namespace.as_deref().unwrap_or(policy_ns), &secret.name).await?;
    let desired_conditions = super::policy_common::reconcile_publishing(
        &ctx.store,
        &ctx.store.policies.basic_auth_policies,
        "BasicAuthPolicy",
        &policy.metadata,
        || reconcile_inner(&policy, &ctx.store),
    )?;

    let name = policy.metadata.name.as_deref().unwrap_or_default();
    let namespace = policy.metadata.namespace.as_deref().unwrap_or_default();

    let api: Api<BasicAuthPolicy> = Api::namespaced(ctx.client.clone(), namespace);
    if let Err(e) = super::policy_status::write_single(&ctx.store, &api, policy.as_ref(), desired_conditions).await {
        log::warn!("failed to write BasicAuthPolicy status for {namespace}/{name}: {e}; retrying");
        return Err(e.into());
    }

    // Siblings on the same target and data plane acks re-run this policy
    // through the store's events.
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_types::{BasicAuthPolicySpec, BasicAuthSpec, PolicyTargetRef, SecretRef};
    use crate::store::{ConfigStore, SecretState};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use std::collections::HashMap;

    fn make_policy(name: &str, ns: &str, target_name: &str, secret_name: &str) -> BasicAuthPolicy {
        BasicAuthPolicy {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(ns.to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: BasicAuthPolicySpec {
                target_ref: PolicyTargetRef {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    name: target_name.to_string(),
                    section_name: None,
                },
                basic_auth: BasicAuthSpec {
                    secret_ref: SecretRef {
                        name: secret_name.to_string(),
                        namespace: None,
                    },
                    realm: None,
                },
            },
            status: None,
        }
    }

    /// A Secret in another namespace needs a ReferenceGrant from this
    /// policy's own group, `portus-gateway.dev`; one naming the Gateway API
    /// group grants nothing to a Portus kind (it was the only group accepted).
    #[test]
    fn test_cross_namespace_secret_needs_a_grant_from_the_portus_group() {
        use crate::store::{ReferenceGrantFrom, ReferenceGrantState, ReferenceGrantTo};
        let reconcile_with_grant = |from_group: &str| {
            let store = ConfigStore::new();
            store.referenced.secrets.insert(
                NamespacedName { namespace: "creds".to_string(), name: "shared".to_string() },
                SecretState { data: HashMap::new() },
            );
            store.reference_grants.insert(
                NamespacedName { namespace: "creds".to_string(), name: "allow".to_string() },
                ReferenceGrantState {
                    namespace: "creds".to_string(),
                    from: vec![ReferenceGrantFrom {
                        group: from_group.to_string(),
                        kind: "BasicAuthPolicy".to_string(),
                        namespace: "apps".to_string(),
                    }],
                    to: vec![ReferenceGrantTo { group: String::new(), kind: "Secret".to_string(), name: None }],
                },
            );
            let mut policy = make_policy("p", "apps", "my-route", "shared");
            policy.spec.basic_auth.secret_ref.namespace = Some("creds".to_string());
            reconcile_inner(&policy, &store).unwrap()
        };

        let granted = reconcile_with_grant("portus-gateway.dev");
        assert_eq!((granted[1].type_.as_str(), granted[1].status.as_str()), ("ResolvedRefs", "True"));

        let wrong_group = reconcile_with_grant("gateway.networking.k8s.io");
        assert_eq!((wrong_group[1].status.as_str(), wrong_group[1].reason.as_str()), ("False", "RefNotPermitted"));
    }

    #[test]
    fn test_accepted_when_secret_exists() {
        let store = ConfigStore::new();
        store.referenced.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "my-secret".to_string(),
            },
            SecretState {
                data: HashMap::new(),
            },
        );

        let policy = make_policy("ba1", "default", "my-route", "my-secret");
        let conditions = reconcile_inner(&policy, &store).unwrap();

        assert_eq!(conditions[0].type_, "Accepted");
        assert_eq!(conditions[0].status, "True");
    }

    #[test]
    fn test_conflict_older_wins() {
        let store = ConfigStore::new();
        // Need a secret for policies to be accepted
        store.referenced.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "my-secret".to_string(),
            },
            SecretState {
                data: HashMap::new(),
            },
        );

        // Older policy (epoch 1000)
        let mut older = make_policy("ba-older", "default", "my-route", "my-secret");
        older.metadata.creation_timestamp = Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
            k8s_openapi::jiff::Timestamp::from_second(1000).unwrap(),
        ));

        // Newer policy (epoch 2000)
        let mut newer = make_policy("ba-newer", "default", "my-route", "my-secret");
        newer.metadata.creation_timestamp = Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
            k8s_openapi::jiff::Timestamp::from_second(2000).unwrap(),
        ));

        // Reconcile both
        reconcile_inner(&older, &store).unwrap();
        reconcile_inner(&newer, &store).unwrap();

        let older_key = NamespacedName {
            namespace: "default".to_string(),
            name: "ba-older".to_string(),
        };
        let newer_key = NamespacedName {
            namespace: "default".to_string(),
            name: "ba-newer".to_string(),
        };

        let older_state = store.policies.basic_auth_policies.get(&older_key).unwrap();
        let newer_state = store.policies.basic_auth_policies.get(&newer_key).unwrap();

        assert!(older_state.accepted, "older policy should be accepted");
        assert!(!newer_state.accepted, "newer policy should NOT be accepted");
    }

    #[test]
    fn test_default_realm() {
        let store = ConfigStore::new();
        store.referenced.secrets.insert(
            NamespacedName {
                namespace: "default".to_string(),
                name: "my-secret".to_string(),
            },
            SecretState {
                data: HashMap::new(),
            },
        );

        let policy = make_policy("ba1", "default", "my-route", "my-secret");
        reconcile_inner(&policy, &store).unwrap();

        let key = NamespacedName {
            namespace: "default".to_string(),
            name: "ba1".to_string(),
        };
        let stored = store.policies.basic_auth_policies.get(&key).unwrap();
        assert_eq!(stored.realm, "Restricted");
    }
}
