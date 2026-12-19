//! OIDCClient reconciler: registers an application with an IdentityProvider.
//!
//! The client id is `<namespace>.<name>` (namespace names hold no dots, so it
//! splits unambiguously). A Confidential client gets a random secret the
//! controller writes, with the id and issuer, into a Secret next to the
//! OIDCClient; portus-idp only ever sees the secret's SHA-256. The Secret is
//! reused across reconciles, so the credentials are stable until it is
//! deleted (which rotates them).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use k8s_openapi::api::core::v1::{Namespace, Secret};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, OwnerReference};
use k8s_openapi::ByteString;
use kube::api::{Api, PostParams};
use kube::runtime::controller::Action;
use kube::Resource;
use portus_types::idp::Client;
use sha2::{Digest, Sha256};

use super::identity_provider::{client_allowed, registration_status};
use super::{ReconcileContext, ReconcileError};
use crate::idp_types::{OIDCClient, OIDCClientSpec};
use crate::status;
use crate::store::{ConfigStore, NamespacedName, OidcClientState};

/// The spec, checked.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidClient {
    pub identity_provider: NamespacedName,
    pub public: bool,
    pub redirect_uris: Vec<String>,
    pub allowed_groups: Vec<String>,
    pub require_pkce: bool,
    pub secret_name: String,
    pub post_logout_redirect_uris: Vec<String>,
    /// `agent:<ns>/<name>` or `agent:<ns>/*`.
    pub exchange_agents: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
}

pub fn client_id(namespace: &str, name: &str) -> String {
    format!("{namespace}.{name}")
}

/// An exact redirect URI: https, http on a loopback address (RFC 8252 §7.3),
/// or, for a Public client, a private-use scheme (`com.example.app:/cb`).
/// Never a fragment.
pub fn valid_redirect_uri(uri: &str, public: bool) -> Result<(), String> {
    if uri.contains('#') {
        return Err(format!("redirect URI {uri:?} has a fragment"));
    }
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("redirect URI {uri:?} has whitespace"));
    }
    if let Some(rest) = uri.strip_prefix("https://") {
        return if rest.split(['/', '?']).next().is_some_and(|h| !h.is_empty() && !h.contains('@')) {
            Ok(())
        } else {
            Err(format!("redirect URI {uri:?} has no host"))
        };
    }
    if let Some(rest) = uri.strip_prefix("http://") {
        let host = rest.split(['/', '?']).next().unwrap_or_default();
        let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
        return if matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
            Ok(())
        } else {
            Err(format!("redirect URI {uri:?}: http is allowed only on a loopback address"))
        };
    }
    match uri.split_once(':') {
        Some((scheme, _)) if public && scheme.contains('.') && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) => Ok(()),
        _ => Err(format!("redirect URI {uri:?} must be https, http on a loopback address, or (Public clients) a reverse-DNS scheme")),
    }
}

/// Where a logout token may be POSTed: an absolute https URI, or http to a
/// Service inside the cluster (its traffic stays there). Never a fragment,
/// and never an IP address: portus-idp must not be pointed at internal
/// endpoints (cloud metadata, node addresses) by whoever writes an OIDCClient.
fn valid_backchannel_logout_uri(uri: &str) -> Result<(), String> {
    let u = reqwest::Url::parse(uri).map_err(|e| format!("{uri:?} is not an absolute URI ({e})"))?;
    // The URL parser repairs `https:///x` into host `x`: refuse it instead.
    let host = if uri.split_once("://").is_some_and(|(_, rest)| !rest.starts_with('/')) { u.host_str().unwrap_or_default() } else { "" };
    if host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok() {
        return Err(format!("{uri:?} names an IP address; use a host name"));
    }
    if u.fragment().is_some() {
        return Err(format!("{uri:?} has a fragment"));
    }
    match u.scheme() {
        "https" if !host.is_empty() => Ok(()),
        "http" if host.ends_with(".svc") || host.ends_with(".svc.cluster.local") => Ok(()),
        _ => Err(format!("{uri:?} must be https, or http to a Service in the cluster (*.svc or *.svc.cluster.local)")),
    }
}

pub fn validate(spec: &OIDCClientSpec, namespace: &str, name: &str) -> Result<ValidClient, String> {
    let public = match spec.client_type.as_deref().unwrap_or("Confidential") {
        "Confidential" => false,
        "Public" => true,
        other => return Err(format!("type {other:?} is not Confidential or Public")),
    };
    if spec.redirect_uris.is_empty() {
        return Err("redirectURIs must name at least one URI".into());
    }
    for uri in &spec.redirect_uris {
        valid_redirect_uri(uri, public)?;
    }
    for uri in &spec.post_logout_redirect_uris {
        valid_redirect_uri(uri, public).map_err(|e| format!("postLogoutRedirectURIs: {e}"))?;
    }
    if let Some(uri) = &spec.backchannel_logout_uri {
        valid_backchannel_logout_uri(uri).map_err(|e| format!("backchannelLogoutURI: {e}"))?;
    }
    if public && spec.require_pkce == Some(false) {
        return Err("a Public client must use PKCE: requirePKCE cannot be false".into());
    }
    let r = &spec.identity_provider_ref;
    if r.name.is_empty() {
        return Err("identityProviderRef.name is empty".into());
    }
    let mut exchange_agents = Vec::new();
    if let Some(x) = &spec.token_exchange {
        if public {
            return Err("tokenExchange needs a Confidential client".into());
        }
        if x.agents.is_empty() {
            return Err("tokenExchange.agents must name at least one Agent (or \"*\")".into());
        }
        for a in &x.agents {
            let label = a == "*" || (!a.is_empty() && a.len() <= 253 && a.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') && !a.starts_with(['-', '.']));
            if !label {
                return Err(format!("tokenExchange.agents: {a:?} is not an Agent name or \"*\""));
            }
            exchange_agents.push(format!("agent:{namespace}/{a}"));
        }
        exchange_agents.sort();
        exchange_agents.dedup();
    }
    Ok(ValidClient {
        identity_provider: NamespacedName { namespace: r.namespace.clone().unwrap_or_else(|| namespace.to_string()), name: r.name.clone() },
        public,
        redirect_uris: spec.redirect_uris.clone(),
        allowed_groups: spec.allowed_groups.clone(),
        require_pkce: spec.require_pkce.unwrap_or(true),
        secret_name: spec.secret_name.clone().unwrap_or_else(|| format!("{name}-oidc")),
        post_logout_redirect_uris: spec.post_logout_redirect_uris.clone(),
        exchange_agents,
        backchannel_logout_uri: spec.backchannel_logout_uri.clone(),
    })
}

pub fn new_secret() -> String {
    let bytes: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn secret_sha256(secret: &str) -> String {
    Sha256::digest(secret.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn owner_ref(c: &OIDCClient) -> Option<OwnerReference> {
    Some(OwnerReference {
        api_version: OIDCClient::api_version(&()).to_string(),
        kind: OIDCClient::kind(&()).to_string(),
        name: c.metadata.name.clone()?,
        uid: c.metadata.uid.clone()?,
        controller: Some(true),
        block_owner_deletion: Some(true),
    })
}

/// The credentials Secret: reuse its secret, write what is missing. A Secret
/// of that name that this OIDCClient does not own is never overwritten.
async fn ensure_secret(api: &Api<Secret>, c: &OIDCClient, valid: &ValidClient, id: &str, issuer: &str) -> Result<Option<String>, String> {
    let existing = api.get_opt(&valid.secret_name).await.map_err(|e| format!("reading Secret {}: {e}", valid.secret_name))?;
    let uid = c.metadata.uid.clone();
    if let Some(s) = &existing
        && !s.metadata.owner_references.iter().flatten().any(|o| Some(&o.uid) == uid.as_ref())
    {
        return Err(format!("Secret {} exists and does not belong to this OIDCClient", valid.secret_name));
    }
    let get = |k: &str| existing.as_ref().and_then(|s| s.data.as_ref()?.get(k)).and_then(|b| String::from_utf8(b.0.clone()).ok());
    let secret = if valid.public { None } else { Some(get("client_secret").filter(|s| s.len() >= 32).unwrap_or_else(new_secret)) };
    let mut data = BTreeMap::from([
        ("client_id".to_string(), ByteString(id.as_bytes().to_vec())),
        ("issuer".to_string(), ByteString(issuer.as_bytes().to_vec())),
    ]);
    if let Some(s) = &secret {
        data.insert("client_secret".into(), ByteString(s.as_bytes().to_vec()));
    }
    if existing.as_ref().and_then(|s| s.data.as_ref()) != Some(&data) {
        let mut obj = existing.clone().unwrap_or_default();
        obj.metadata.name = Some(valid.secret_name.clone());
        obj.metadata.namespace = c.metadata.namespace.clone();
        obj.metadata.owner_references = owner_ref(c).map(|o| vec![o]);
        obj.metadata.labels.get_or_insert_with(Default::default).insert("app.kubernetes.io/managed-by".into(), "portus-gateway".into());
        obj.type_ = Some("Opaque".into());
        obj.data = Some(data);
        let result = if existing.is_some() {
            status::with_write_timeout("replace client secret", api.replace(&valid.secret_name, &PostParams::default(), &obj)).await
        } else {
            status::with_write_timeout("create client secret", api.create(&PostParams::default(), &obj)).await
        };
        result.map_err(|e| format!("writing Secret {}: {e}", valid.secret_name))?;
    }
    Ok(secret)
}

/// Eviction hook: the OIDCClient is gone.
pub fn forget(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    let key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let gone = store.idp.oidc_clients.remove(&key).is_some();
    if gone {
        store.idp.idp_changed.notify_one();
    }
    gone
}

fn store_client(store: &ConfigStore, key: NamespacedName, state: OidcClientState) {
    let changed = store.idp.oidc_clients.get(&key).is_none_or(|c| *c != state);
    if changed {
        store.idp.oidc_clients.insert(key, state);
        store.idp.idp_changed.notify_one();
    }
}

pub(super) async fn namespace_labels(ctx: &ReconcileContext, namespace: &str) -> BTreeMap<String, String> {
    if let Some(l) = ctx.store.namespace_labels.get(namespace) {
        return l.clone();
    }
    let api: Api<Namespace> = Api::all(ctx.client.clone());
    api.get_opt(namespace).await.ok().flatten().and_then(|n| n.metadata.labels).unwrap_or_default()
}

pub async fn reconcile_oidc_client(c: Arc<OIDCClient>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    let name = c.metadata.name.clone().ok_or_else(|| ReconcileError::MissingField("metadata.name".into()))?;
    let namespace = c.metadata.namespace.clone().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".into()))?;
    let generation = c.metadata.generation.unwrap_or(0);
    let key = NamespacedName { namespace: namespace.clone(), name: name.clone() };
    let id = client_id(&namespace, &name);
    let refuse = |reason: &str, msg: &str| {
        forget(&ctx.store, &namespace, &name);
        vec![status::build_condition("Accepted", false, reason, msg, generation)]
    };

    let conditions: Vec<Condition> = match validate(&c.spec, &namespace, &name) {
        Err(why) => refuse("Invalid", &why),
        Ok(valid) => {
            let idp = ctx.store.idp.identity_providers.get(&valid.identity_provider).map(|s| s.clone());
            match idp {
                None => {
                    forget(&ctx.store, &namespace, &name);
                    super::identity_provider::not_found_conditions(&ctx.store, &valid.identity_provider, generation)
                }
                Some(idp) => {
                    let labels = namespace_labels(&ctx, &namespace).await;
                    if !client_allowed(&idp.allowed_clients, &valid.identity_provider.namespace, &namespace, &labels) {
                        refuse("NotAllowed", &format!("IdentityProvider {} does not allow clients from namespace {namespace} (allowedClients)", valid.identity_provider))
                    } else {
                        let api: Api<Secret> = Api::namespaced(ctx.client.clone(), &namespace);
                        match ensure_secret(&api, &c, &valid, &id, &idp.issuer).await {
                            Err(why) => refuse("SecretConflict", &why),
                            Ok(secret) => {
                                store_client(
                                    &ctx.store,
                                    key.clone(),
                                    OidcClientState {
                                        identity_provider: valid.identity_provider.clone(),
                                        client: Client {
                                            client_id: id.clone(),
                                            secret_sha256: secret.as_deref().map(secret_sha256),
                                            redirect_uris: valid.redirect_uris.clone(),
                                            allowed_groups: valid.allowed_groups.clone(),
                                            require_pkce: valid.require_pkce || valid.public,
                                            post_logout_redirect_uris: valid.post_logout_redirect_uris.clone(),
                                            exchange_agents: valid.exchange_agents.clone(),
                                            backchannel_logout_uri: valid.backchannel_logout_uri.clone(),
                                        },
                                    },
                                );
                                vec![status::build_condition("Accepted", true, "Accepted", &format!("Registered; credentials in Secret {}", valid.secret_name), generation)]
                            }
                        }
                    }
                }
            }
        }
    };

    let accepted = conditions.iter().any(|c| c.type_ == "Accepted" && c.status == "True");
    let current: Vec<Condition> = c.status.as_ref().map(|s| s.conditions.clone()).unwrap_or_default();
    let current_id = c.status.as_ref().and_then(|s| s.client_id.clone());
    let desired_id = accepted.then(|| id.clone());
    let desired_status = registration_status::<OIDCClient>(&namespace, &name, "clientID", desired_id.as_deref(), &conditions);
    let api: Api<OIDCClient> = Api::namespaced(ctx.client.clone(), &namespace);
    if current_id != desired_id {
        status::with_write_timeout(
            "OIDCClient status",
            api.patch_status(&name, &kube::api::PatchParams::apply("portus-controller").force(), &kube::api::Patch::Apply(&desired_status)),
        )
        .await?;
    } else {
        status::patch_status_if_changed(&api, &name, desired_status, &current, &conditions).await?;
    }
    // Re-check now and then: a deleted credentials Secret is rewritten.
    Ok(Action::requeue(Duration::from_secs(600)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idp_types::IdentityProviderRef;

    fn spec() -> OIDCClientSpec {
        OIDCClientSpec {
            identity_provider_ref: IdentityProviderRef { name: "corp".into(), namespace: Some("portus".into()) },
            redirect_uris: vec!["https://notes.example.com/auth/callback".into()],
            ..Default::default()
        }
    }

    #[test]
    fn a_confidential_client_requires_pkce_by_default_and_names_its_secret() {
        let v = validate(&spec(), "notes", "notes").unwrap();
        assert!(!v.public && v.require_pkce);
        assert_eq!(v.secret_name, "notes-oidc");
        assert_eq!(v.identity_provider, NamespacedName { namespace: "portus".into(), name: "corp".into() });
        assert_eq!(client_id("notes", "notes"), "notes.notes");
        let mut same_ns = spec();
        same_ns.identity_provider_ref.namespace = None;
        assert_eq!(validate(&same_ns, "notes", "n").unwrap().identity_provider.namespace, "notes");
    }

    #[tokio::test]
    async fn a_client_naming_a_missing_identity_provider_reports_resolved_refs_false() {
        use kube::client::Body;
        let patches = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = patches.clone();
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let seen = seen.clone();
            async move {
                let body = req.into_body().collect_bytes().await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                seen.lock().unwrap().push(body);
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(br#"{"apiVersion":"portus-gateway.dev/v1beta1","kind":"OIDCClient","metadata":{"name":"notes","namespace":"notes"},"spec":{"identityProviderRef":{"name":"x"},"redirectURIs":[]}}"#.to_vec()))
                        .unwrap(),
                )
            }
        });
        let store = Arc::new(ConfigStore::new());
        store.idp.identity_providers.insert(NamespacedName { namespace: "portus".into(), name: "corp".into() }, Default::default());
        let ctx = Arc::new(ReconcileContext { store, client: kube::Client::new(svc, "default") });
        let mut sp = spec();
        sp.identity_provider_ref.name = "portus-idp".into();
        let c = OIDCClient { metadata: kube::api::ObjectMeta { name: Some("notes".into()), namespace: Some("notes".into()), generation: Some(1), ..Default::default() }, spec: sp, status: None };
        reconcile_oidc_client(Arc::new(c), ctx).await.unwrap();
        let status: serde_json::Value = serde_json::from_str(patches.lock().unwrap().last().expect("a status patch")).unwrap();
        let resolved = status["status"]["conditions"].as_array().unwrap().iter().find(|c| c["type"] == "ResolvedRefs").expect("ResolvedRefs").clone();
        assert_eq!((resolved["status"].as_str(), resolved["reason"].as_str()), (Some("False"), Some("IdentityProviderNotFound")));
        assert_eq!(resolved["message"], "identityProviderRef names IdentityProvider portus/portus-idp, which does not exist or is not accepted; accepted IdentityProviders: portus/corp. The ref names an IdentityProvider object (kubectl get identityproviders -A), not the portus-idp Deployment");
    }

    #[test]
    fn a_public_client_cannot_turn_pkce_off() {
        let mut s = spec();
        s.client_type = Some("Public".into());
        s.require_pkce = Some(false);
        assert!(validate(&s, "n", "c").unwrap_err().contains("PKCE"));
        s.client_type = Some("Secret".into());
        assert!(validate(&s, "n", "c").unwrap_err().contains("Confidential or Public"));
    }

    #[test]
    fn token_exchange_names_agents_of_the_client_s_own_namespace() {
        use crate::idp_types::ClientTokenExchange;
        assert!(validate(&spec(), "n", "c").unwrap().exchange_agents.is_empty(), "off unless set");
        let with = |agents: &[&str]| OIDCClientSpec { token_exchange: Some(ClientTokenExchange { agents: agents.iter().map(|a| a.to_string()).collect() }), ..spec() };
        assert_eq!(validate(&with(&["expert-a", "*", "expert-a"]), "agentkit", "hub").unwrap().exchange_agents, ["agent:agentkit/*", "agent:agentkit/expert-a"]);
        assert!(validate(&with(&[]), "n", "c").unwrap_err().contains("at least one"));
        assert!(validate(&with(&["other/expert"]), "n", "c").unwrap_err().contains("not an Agent name"));
        let mut public = with(&["*"]);
        public.client_type = Some("Public".into());
        assert!(validate(&public, "n", "c").unwrap_err().contains("Confidential"));
    }

    #[test]
    fn redirect_uris_are_https_loopback_http_or_a_public_client_s_own_scheme() {
        assert!(valid_redirect_uri("https://app.example.com/cb?x=1", false).is_ok());
        assert!(valid_redirect_uri("http://127.0.0.1:8250/cb", false).is_ok());
        assert!(valid_redirect_uri("http://localhost/cb", false).is_ok());
        assert!(valid_redirect_uri("http://[::1]:9000/cb", false).is_ok());
        assert!(valid_redirect_uri("http://app.example.com/cb", false).is_err(), "plain http elsewhere");
        assert!(valid_redirect_uri("http://localhost.evil.com/cb", false).is_err());
        assert!(valid_redirect_uri("https://app.example.com/cb#frag", false).is_err());
        assert!(valid_redirect_uri("https:///cb", false).is_err());
        assert!(valid_redirect_uri("https://user@evil.com/cb", false).is_err());
        assert!(valid_redirect_uri("com.example.app:/cb", true).is_ok());
        assert!(valid_redirect_uri("com.example.app:/cb", false).is_err(), "only Public clients use app schemes");
        assert!(valid_redirect_uri("javascript:alert(1)", true).is_err());
        let mut s = spec();
        s.redirect_uris.clear();
        assert!(validate(&s, "n", "c").is_err());
    }

    #[test]
    fn post_logout_redirect_uris_follow_the_redirect_uri_rules() {
        let mut sp = spec();
        sp.post_logout_redirect_uris = vec!["https://notes.example.com/bye".into()];
        assert_eq!(validate(&sp, "notes", "notes").unwrap().post_logout_redirect_uris, ["https://notes.example.com/bye"]);
        sp.post_logout_redirect_uris = vec!["http://notes.example.com/bye".into()];
        assert!(validate(&sp, "notes", "notes").unwrap_err().starts_with("postLogoutRedirectURIs:"));
    }

    #[test]
    fn a_backchannel_logout_uri_is_https_or_http_to_an_in_cluster_service() {
        let with = |uri: &str| validate(&OIDCClientSpec { backchannel_logout_uri: Some(uri.into()), ..spec() }, "n", "c").map(|v| v.backchannel_logout_uri);
        assert_eq!(validate(&spec(), "n", "c").unwrap().backchannel_logout_uri, None, "off unless set");
        for ok in ["https://notes.example.com/bcl?x=1", "http://notes.notes.svc/bcl", "http://notes.notes.svc.cluster.local:8080/bcl"] {
            assert_eq!(with(ok).unwrap().as_deref(), Some(ok));
        }
        for bad in ["http://notes.example.com/bcl", "http://10.0.0.1/bcl", "http://svc/bcl", "http://notes.svc.example.com/bcl", "https://notes.example.com/bcl#f", "/bcl", "ftp://notes.notes.svc/bcl", "https:///bcl", "https://10.0.0.1/bcl", "https://169.254.169.254/latest", "https://[::1]/bcl", "https://[fd00::1]:8443/bcl"] {
            assert!(with(bad).unwrap_err().starts_with("backchannelLogoutURI:"), "{bad}");
        }
    }

    #[test]
    fn secrets_are_long_random_and_only_their_hash_is_shared() {
        let (a, b) = (new_secret(), new_secret());
        assert_ne!(a, b);
        assert!(a.len() >= 43, "256 bits");
        assert_eq!(secret_sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn forgetting_a_client_tells_portus_idp() {
        let store = ConfigStore::new();
        let key = NamespacedName { namespace: "n".into(), name: "c".into() };
        store_client(&store, key.clone(), OidcClientState { identity_provider: key.clone(), client: Client::default() });
        assert!(forget(&store, "n", "c"));
        assert!(!forget(&store, "n", "c"));
    }
}
