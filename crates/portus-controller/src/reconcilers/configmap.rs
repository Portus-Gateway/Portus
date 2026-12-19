//! ConfigMaps: the controller caches the data of the ConfigMaps a Gateway's
//! frontend validation or a BackendTLSPolicy names as a CA bundle. The watch
//! and the cache are [`super::referenced`].

use super::referenced::Cached;
use crate::store::{ConfigStore, NamespacedName, SecretState};
use dashmap::DashMap;
use k8s_openapi::api::core::v1::ConfigMap;

impl Cached for ConfigMap {
    const KIND: &'static str = "ConfigMap";

    fn cache(store: &ConfigStore) -> &DashMap<NamespacedName, SecretState> {
        &store.referenced.config_maps
    }

    fn data(&self) -> SecretState {
        SecretState { data: self.data.iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect() }
    }

    /// A BackendTLSPolicy built from this CA no longer has it: its PEM is
    /// cleared, so the compile denies the backend instead of trusting a copy
    /// nothing refreshes. The policy's next reconcile fetches the CA again.
    fn forgotten(store: &ConfigStore, key: &NamespacedName) {
        let mut cleared = Vec::new();
        for mut policy in store.policies.backend_tls_policies.iter_mut() {
            if policy.key().namespace == key.namespace && policy.ca_refs.contains(&key.name) && !policy.ca_cert_pem.is_empty() {
                policy.ca_cert_pem.clear();
                cleared.push(policy.key().to_string());
            }
        }
        if !cleared.is_empty() {
            log::warn!("ConfigMap {key}: its CA data was dropped; BackendTLSPolicy {} deny their backends until it is fetched again", cleared.join(", "));
            store.notify_change();
        }
    }
}
