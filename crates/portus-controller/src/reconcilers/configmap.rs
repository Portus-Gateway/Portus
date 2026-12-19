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
        &store.config_maps
    }

    fn data(&self) -> SecretState {
        SecretState { data: self.data.iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect() }
    }
}
