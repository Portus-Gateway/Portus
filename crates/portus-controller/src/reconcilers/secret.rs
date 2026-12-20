//! Secrets: the controller caches the data of the Secrets a Gateway
//! (certificateRefs, backend client certificate), BasicAuthPolicy,
//! APIKeyAuthPolicy or AIProvider references, and of the gRPC TLS Secret the
//! data plane certificates are issued from. The watch and the cache are
//! [`super::referenced`]. Every change to the cached copy publishes
//! `Event::Secret`: the Gateways and auth policies naming the Secret re-run.

use super::referenced::Cached;
use crate::store::{ConfigStore, Event, NamespacedName, SecretState};
use dashmap::DashMap;
use k8s_openapi::api::core::v1::Secret;

impl Cached for Secret {
    const KIND: &'static str = "Secret";

    fn cache(store: &ConfigStore) -> &DashMap<NamespacedName, SecretState> {
        &store.referenced.secrets
    }

    /// `data` decoded as UTF-8 (other values are skipped), with `stringData`
    /// taking precedence.
    fn data(&self) -> SecretState {
        let mut data: std::collections::HashMap<String, String> = self
            .data
            .iter()
            .flatten()
            .filter_map(|(k, v)| String::from_utf8(v.0.clone()).ok().map(|s| (k.clone(), s)))
            .collect();
        data.extend(self.string_data.iter().flatten().map(|(k, v)| (k.clone(), v.clone())));
        SecretState { data }
    }

    fn changed(store: &ConfigStore, key: &NamespacedName) {
        store.publish(Event::Secret(key.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_decodes_utf8_and_string_data_wins() {
        let secret = Secret {
            data: Some(
                [
                    ("user".to_string(), k8s_openapi::ByteString(b"alice".to_vec())),
                    ("binary".to_string(), k8s_openapi::ByteString(vec![0xff, 0xfe])),
                    ("both".to_string(), k8s_openapi::ByteString(b"from-data".to_vec())),
                ]
                .into(),
            ),
            string_data: Some([("both".to_string(), "from-string-data".to_string())].into()),
            ..Default::default()
        };
        let data = secret.data().data;
        assert_eq!(data.get("user").map(String::as_str), Some("alice"));
        assert!(!data.contains_key("binary"));
        assert_eq!(data.get("both").map(String::as_str), Some("from-string-data"));
    }
}
