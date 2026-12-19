//! Per-Gateway data plane client certificates (design D-7).
//!
//! The chart's gRPC TLS Secret in the release namespace holds the CA bundle
//! (`ca.crt`, two CAs during a rotation), the signing CA's key (`ca.key`) and
//! the controller's own server certificate. None of that leaves the release
//! namespace: each Gateway's namespace gets a Secret with the CA bundle and a
//! client certificate and key of its own, whose URI SAN names the Gateway
//! (`portus_types::mtls::gateway_uri`). The controller and the ledger
//! authorize every call against that name.
//!
//! A certificate is re-issued when a third of its validity is left, when the
//! CA bundle or the signing CA changed, or when it names another Gateway. The
//! provisioner checks on every Gateway reconcile; [`renew_loop`] checks the
//! Secret of every Gateway the controller holds between reconciles.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

/// Keys of the Secret in a Gateway's namespace.
pub const CA_BUNDLE: &str = "ca.crt";
pub const CERT: &str = "tls.crt";
pub const KEY: &str = "tls.key";
/// The signing CA's private key, only in the release namespace's Secret.
pub const CA_KEY: &str = "ca.key";

/// Why no certificate could be issued. Never carries key material.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("gRPC TLS Secret {secret} has no `{key}` key; helm upgrade regenerates it, or add the CA's private key yourself")]
    MissingKey { secret: String, key: &'static str },
    #[error("gRPC TLS Secret {secret}: {what}")]
    BadCa { secret: String, what: String },
    #[error("issuing the data plane certificate for Gateway {gateway}: {what}")]
    Issue { gateway: String, what: String },
}

/// Signs data plane certificates with the CA in the release Secret.
pub struct Issuer {
    signing: rcgen::Issuer<'static, rcgen::KeyPair>,
    signing_der: CertificateDer<'static>,
    bundle: Vec<u8>,
    validity: Duration,
}

impl Issuer {
    /// From the release Secret: `ca.crt` (bundle) and `ca.key`, whose CA is
    /// the bundle certificate with the matching public key.
    pub fn from_source(source: &Secret, validity: Duration) -> Result<Self, IdentityError> {
        use rcgen::PublicKeyData;
        let secret = format!(
            "{}/{}",
            source.metadata.namespace.as_deref().unwrap_or_default(),
            source.metadata.name.as_deref().unwrap_or_default()
        );
        let get = |key: &'static str| {
            source
                .data
                .as_ref()
                .and_then(|d| d.get(key))
                .map(|v| v.0.clone())
                .ok_or_else(|| IdentityError::MissingKey { secret: secret.clone(), key })
        };
        let bad = |what: String| IdentityError::BadCa { secret: secret.clone(), what };
        let bundle = get(CA_BUNDLE)?;
        let key_pem = String::from_utf8(get(CA_KEY)?).map_err(|_| bad("ca.key is not PEM text".into()))?;
        let key = rcgen::KeyPair::from_pem(&key_pem).map_err(|_| bad("ca.key holds no usable private key".into()))?;
        let spki = key.subject_public_key_info();
        let signing_der = CertificateDer::pem_slice_iter(&bundle)
            .filter_map(Result::ok)
            .find(|der| {
                x509_parser::parse_x509_certificate(der).is_ok_and(|(_, c)| c.tbs_certificate.subject_pki.raw == spki.as_slice())
            })
            .ok_or_else(|| bad("no certificate in ca.crt matches ca.key".into()))?;
        let signing = rcgen::Issuer::from_ca_cert_der(&signing_der, key).map_err(|e| bad(format!("the signing CA in ca.crt: {e}")))?;
        Ok(Self { signing, signing_der, bundle, validity })
    }

    /// The data for Gateway `namespace/name`'s Secret: `existing` when it is
    /// still good at `now`, else a newly issued certificate and key.
    pub fn secret_data(
        &self,
        namespace: &str,
        name: &str,
        existing: Option<&BTreeMap<String, ByteString>>,
        now: SystemTime,
    ) -> Result<BTreeMap<String, ByteString>, IdentityError> {
        if let Some(data) = existing
            && self.is_current(namespace, name, data, now)
        {
            return Ok(data.clone());
        }
        let (cert, key) = self.issue(namespace, name, now).map_err(|what| IdentityError::Issue { gateway: format!("{namespace}/{name}"), what })?;
        Ok(BTreeMap::from([
            (CA_BUNDLE.to_string(), ByteString(self.bundle.clone())),
            (CERT.to_string(), ByteString(cert.into_bytes())),
            (KEY.to_string(), ByteString(key.into_bytes())),
        ]))
    }

    /// Same bundle, a key, a certificate for this Gateway signed by the
    /// current signing CA, and more than a third of its validity left.
    fn is_current(&self, namespace: &str, name: &str, data: &BTreeMap<String, ByteString>, now: SystemTime) -> bool {
        let (Some(bundle), Some(cert), Some(_)) = (data.get(CA_BUNDLE), data.get(CERT), data.get(KEY)) else {
            return false;
        };
        let Ok(cert) = CertificateDer::from_pem_slice(&cert.0) else { return false };
        let renew_at = portus_types::mtls::not_after(&cert).map(|t| t - (self.validity.as_secs() / 3) as i64);
        bundle.0 == self.bundle
            && portus_types::mtls::gateway_of_cert(&cert).is_some_and(|(ns, n)| ns == namespace && n == name)
            && renew_at.is_some_and(|t| unix(now) < t)
            && self.signed_this(&cert, now)
    }

    fn signed_this(&self, cert: &CertificateDer<'_>, now: SystemTime) -> bool {
        let mut roots = rustls::RootCertStore::empty();
        if roots.add(self.signing_der.clone()).is_err() {
            return false;
        }
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let Ok(verifier) = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.into(), provider).build() else {
            return false;
        };
        let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(unix(now).max(0) as u64));
        verifier.verify_client_cert(cert, &[], now).is_ok()
    }

    /// (certificate PEM, key PEM) for the Gateway, valid from a minute ago
    /// (clock skew) for `validity`.
    fn issue(&self, namespace: &str, name: &str, now: SystemTime) -> Result<(String, String), String> {
        let uri = portus_types::mtls::gateway_uri(namespace, name);
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, "portus-dataplane");
        params.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().map_err(|e| format!("URI SAN: {e}"))?)];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let start = time::OffsetDateTime::from(now);
        params.not_before = start - time::Duration::minutes(1);
        params.not_after = start + self.validity;
        let key = rcgen::KeyPair::generate().map_err(|e| format!("key generation: {e}"))?;
        let cert = params.signed_by(&key, &self.signing).map_err(|e| format!("signing: {e}"))?;
        Ok((cert.pem(), key.serialize_pem()))
    }
}

/// Check the certificate of every Gateway the controller holds every
/// `validity / 10` (1 to 10 min) and renew the ones that are due, between
/// Gateway reconciles.
pub async fn renew_loop(client: kube::Client, store: std::sync::Arc<crate::store::ConfigStore>, source_namespace: String, source_name: String, validity: Duration) {
    let every = (validity / 10).clamp(Duration::from_secs(60), Duration::from_secs(600));
    log::info!("data plane certificates: valid {}s, checked every {}s", validity.as_secs(), every.as_secs());
    loop {
        tokio::time::sleep(every).await;
        match renew_due(&client, &store, &source_namespace, &source_name, validity).await {
            Ok(0) => {}
            Ok(n) => log::info!("renewed {n} data plane certificate(s)"),
            Err(e) => log::error!("data plane certificate renewal failed, retrying in {}s: {e}", every.as_secs()),
        }
    }
}

/// Renew the due certificates of the Gateways in `store`. The Secret is
/// found by the name the provisioner gives it (from the Gateway's UID, as
/// the API server reports it), never from labels or owner references a
/// tenant could write. A Secret that cannot be read or written is logged and
/// skipped; the others are still renewed.
async fn renew_due(client: &kube::Client, store: &crate::store::ConfigStore, source_namespace: &str, source_name: &str, validity: Duration) -> Result<usize, String> {
    use crate::gateway_types::Gateway;
    use crate::reconcilers::provisioner::{object_name, FIELD_MANAGER};
    use crate::status::with_write_timeout;
    use kube::api::{Api, ListParams, Patch, PatchParams};
    let source = with_write_timeout("gRPC TLS Secret get", Api::<Secret>::namespaced(client.clone(), source_namespace).get(source_name))
        .await
        .map_err(|e| format!("reading {source_namespace}/{source_name}: {e}"))?;
    let issuer = Issuer::from_source(&source, validity).map_err(|e| e.to_string())?;
    let gateways = with_write_timeout("Gateway list", Api::<Gateway>::all(client.clone()).list(&ListParams::default()))
        .await
        .map_err(|e| format!("listing Gateways: {e}"))?;
    let mut renewed = 0;
    for gw in gateways {
        let (Some(namespace), Some(gateway), Some(uid)) = (gw.metadata.namespace.as_deref(), gw.metadata.name.as_deref(), gw.metadata.uid.as_deref()) else {
            continue;
        };
        if !store.gw.gateways.contains_key(&crate::store::NamespacedName { namespace: namespace.into(), name: gateway.into() }) {
            continue;
        }
        let name = object_name(gateway, uid);
        let secrets = Api::<Secret>::namespaced(client.clone(), namespace);
        let renew = async {
            // Not there yet: the provisioner creates it.
            let Some(secret) = with_write_timeout("data plane TLS Secret get", secrets.get_opt(&name)).await.map_err(|e| e.to_string())? else {
                return Ok(false);
            };
            let data = issuer.secret_data(namespace, gateway, secret.data.as_ref(), SystemTime::now()).map_err(|e| e.to_string())?;
            if secret.data.as_ref() == Some(&data) {
                return Ok(false);
            }
            let patch = Patch::Merge(serde_json::json!({ "data": data }));
            let params = PatchParams { field_manager: Some(FIELD_MANAGER.into()), ..Default::default() };
            with_write_timeout("data plane TLS Secret renew", secrets.patch(&name, &params, &patch)).await.map_err(|e| e.to_string())?;
            Ok::<bool, String>(true)
        };
        match renew.await {
            Ok(true) => renewed += 1,
            Ok(false) => {}
            Err(e) => log::error!("renewing the data plane certificate of Gateway {namespace}/{gateway} (Secret {namespace}/{name}) failed, skipped: {e}"),
        }
    }
    Ok(renewed)
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use portus_types::mtls::{gateway_of_cert, not_after, testing::TestCa};

    const DAY: Duration = Duration::from_secs(86_400);

    fn source(bundle: &str, key: &str) -> Secret {
        Secret {
            metadata: ObjectMeta { name: Some("portus-grpc-tls".into()), namespace: Some("portus".into()), ..Default::default() },
            data: Some(BTreeMap::from([
                (CA_BUNDLE.to_string(), ByteString(bundle.as_bytes().to_vec())),
                (CA_KEY.to_string(), ByteString(key.as_bytes().to_vec())),
            ])),
            ..Default::default()
        }
    }

    fn leaf(data: &BTreeMap<String, ByteString>) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(&data[CERT].0).unwrap()
    }

    /// The certificate chains to `ca` for client auth.
    fn signed_by(cert: &CertificateDer<'_>, ca: &TestCa, now: SystemTime) -> bool {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(ca.pem.as_bytes()).unwrap()).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.into(), provider).build().unwrap();
        let secs = now.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        verifier.verify_client_cert(cert, &[], rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(secs))).is_ok()
    }

    #[test]
    fn issues_a_gateway_certificate_and_renews_it_only_when_due() {
        let ca = TestCa::new("ca");
        let issuer = Issuer::from_source(&source(&ca.pem, &ca.key_pem), DAY).unwrap();
        let t0 = SystemTime::now();

        let first = issuer.secret_data("team-a", "web", None, t0).unwrap();
        assert_eq!(first[CA_BUNDLE].0, ca.pem.as_bytes(), "the bundle travels with the certificate");
        assert!(!first.contains_key(CA_KEY), "the CA key never leaves the release namespace");
        let cert = leaf(&first);
        assert_eq!(gateway_of_cert(&cert), Some(("team-a".into(), "web".into())));
        assert!(signed_by(&cert, &ca, t0));
        let expiry = not_after(&cert).unwrap();
        let t0_secs = t0.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64;
        assert!((expiry - t0_secs - DAY.as_secs() as i64).abs() <= 1, "valid for the configured time");

        // Fresh: kept as is.
        assert_eq!(issuer.secret_data("team-a", "web", Some(&first), t0 + DAY / 2).unwrap(), first);
        // A third of its life left: renewed.
        let renewed = issuer.secret_data("team-a", "web", Some(&first), t0 + DAY * 7 / 10).unwrap();
        assert_ne!(renewed[CERT], first[CERT]);
        assert_ne!(renewed[KEY], first[KEY], "a new key with each certificate");
        assert!(not_after(&leaf(&renewed)).unwrap() > expiry);
        // Another Gateway's certificate is never reused.
        let other = issuer.secret_data("team-b", "web", Some(&first), t0).unwrap();
        assert_eq!(gateway_of_cert(&leaf(&other)), Some(("team-b".into(), "web".into())));
    }

    #[test]
    fn a_ca_rotation_reissues_under_the_new_ca_and_ships_both() {
        let (old, new) = (TestCa::new("old"), TestCa::new("new"));
        let t0 = SystemTime::now();
        let before = Issuer::from_source(&source(&old.pem, &old.key_pem), DAY).unwrap().secret_data("ns", "gw", None, t0).unwrap();

        // Step 1: both CAs trusted, the old one still signs. The bundle
        // changed, so the Secret is rewritten; the certificate stays valid.
        let both = format!("{}{}", old.pem, new.pem);
        let overlap = Issuer::from_source(&source(&both, &old.key_pem), DAY).unwrap().secret_data("ns", "gw", Some(&before), t0).unwrap();
        assert_eq!(overlap[CA_BUNDLE].0, both.as_bytes());
        assert!(signed_by(&leaf(&overlap), &old, t0));

        // Step 2: the new CA signs: every certificate is re-issued under it.
        let rotated = Issuer::from_source(&source(&both, &new.key_pem), DAY).unwrap().secret_data("ns", "gw", Some(&overlap), t0).unwrap();
        assert!(signed_by(&leaf(&rotated), &new, t0));
        assert!(!signed_by(&leaf(&rotated), &old, t0));
    }

    /// One Secret that refuses the write (immutable) is skipped; the other
    /// Gateway's is still renewed. A Gateway the controller does not hold is
    /// never touched, whatever its Secret's labels or owner say.
    #[tokio::test]
    async fn renewal_skips_a_secret_it_cannot_write_and_renews_the_rest() {
        use kube::client::Body;
        use std::sync::{Arc, Mutex};
        let ca = TestCa::new("ca");
        let source = serde_json::to_vec(&source(&ca.pem, &ca.key_pem)).unwrap();
        let gateway = |ns: &str, uid: &str| serde_json::json!({"metadata": {"name": "gw", "namespace": ns, "uid": uid}, "spec": {"gatewayClassName": "portus"}});
        let gateways = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayList", "metadata": {},
            "items": [gateway("good", "aaaaaaaa"), gateway("immutable", "bbbbbbbb"), gateway("not-ours", "cccccccc")],
        }))
        .unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let (source, gateways, log) = (source.clone(), gateways.clone(), Arc::clone(&log));
            async move {
                let (method, path) = (req.method().to_string(), req.uri().path().to_string());
                log.lock().unwrap().push(format!("{method} {path}"));
                let ok = |body: Vec<u8>| http::Response::builder().status(200).header("content-type", "application/json").body(Body::from(body)).unwrap();
                let secret = |ns: &str| serde_json::to_vec(&serde_json::json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "portus-gw-x", "namespace": ns}, "data": {}})).unwrap();
                let response = match (method.as_str(), path.as_str()) {
                    ("GET", "/api/v1/namespaces/portus/secrets/portus-grpc-tls") => ok(source),
                    ("GET", "/apis/gateway.networking.k8s.io/v1/gateways") => ok(gateways),
                    ("GET", p) if p.starts_with("/api/v1/namespaces/good/") => ok(secret("good")),
                    ("GET", p) if p.starts_with("/api/v1/namespaces/immutable/") => ok(secret("immutable")),
                    ("PATCH", p) if p.starts_with("/api/v1/namespaces/immutable/") => http::Response::builder()
                        .status(422)
                        .header("content-type", "application/json")
                        .body(Body::from(br#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"Secret is immutable","reason":"Invalid","code":422}"#.to_vec()))
                        .unwrap(),
                    ("PATCH", p) if p.starts_with("/api/v1/namespaces/good/") => ok(secret("good")),
                    _ => http::Response::builder().status(404).body(Body::from(br#"{"kind":"Status","apiVersion":"v1","status":"Failure","code":404,"reason":"NotFound","message":"not found"}"#.to_vec())).unwrap(),
                };
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = kube::Client::new(svc, "default");
        let store = crate::store::ConfigStore::new();
        for ns in ["immutable", "good"] {
            store.gw.gateways.insert(crate::store::NamespacedName { namespace: ns.into(), name: "gw".into() }, Default::default());
        }

        let renewed = renew_due(&client, &store, "portus", "portus-grpc-tls", DAY).await.unwrap();
        assert_eq!(renewed, 1, "the writable Secret is renewed despite the immutable one");
        let seen = seen.lock().unwrap();
        assert!(seen.contains(&"PATCH /api/v1/namespaces/good/secrets/portus-gw-aaaaaaaa".to_string()), "{seen:?}");
        assert!(seen.contains(&"PATCH /api/v1/namespaces/immutable/secrets/portus-gw-bbbbbbbb".to_string()), "{seen:?}");
        assert!(!seen.iter().any(|r| r.contains("not-ours")), "a Gateway the controller does not hold is left alone: {seen:?}");
    }
}
