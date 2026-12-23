//! IdentityProvider reconciler: Portus as an OpenID Connect provider.
//!
//! For each IdentityProvider the controller
//! - validates the spec (it must live in the Portus namespace, where
//!   portus-idp runs);
//! - reads the upstream client secret;
//! - owns the signing keys: a Secret `<name>-signing-keys` it creates,
//!   rotates every 30 days (a new key is published an hour before it signs)
//!   and prunes once nothing it signed can still be valid;
//! - puts the public keys in `issuer_keys`, so routes that trust the issuer
//!   get them in the compiled config without fetching anything;
//! - writes an HTTPRoute `idp-<name>` sending the issuer's host and path to
//!   the portus-idp Service on the IdentityProvider's `parentRefs`;
//! - and hands portus-idp its configuration ([`bundle_loop`]).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, OwnerReference, Time};
use k8s_openapi::ByteString;
use kube::api::{Api, DeleteParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::Action;
use kube::Resource;
use portus_types::idp::{self, IdpConfig, Provider, SigningKey, Upstream};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::jwt_auth_policy::idp_key_set;
use super::{ReconcileContext, ReconcileError};
use crate::idp_types::{AllowedClients, IdentityProvider, IdentityProviderSpec};
use crate::status;
use crate::store::{AllowedClientsState, ConfigStore, Event, IdentityProviderState, IssuerKeysState, NamespacedName};

/// A signing key is replaced after this long.
pub const ROTATE_AFTER_SECS: u64 = 30 * 86_400;
/// A new key is published this long before it signs, so every data plane
/// and relying party has it first.
pub const PUBLISH_AHEAD_SECS: u64 = 3_600;
/// Re-run this often: rotation and the upstream secret are checked here.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(600);

const DEFAULT_ACCESS_TTL: u64 = 3_600;
const DEFAULT_ID_TTL: u64 = 3_600;
const DEFAULT_SESSION_TTL: u64 = 8 * 3_600;
/// Lifetimes are capped: a token outliving a day defeats rotation and
/// offboarding.
const MAX_TOKEN_TTL: u64 = 86_400;
const MAX_SESSION_TTL: u64 = 30 * 86_400;
const DEFAULT_REFRESH_TTL: u64 = 30 * 86_400;
const MAX_REFRESH_TTL: u64 = 90 * 86_400;

/// Where portus-idp runs, from the chart (`PORTUS_IDP_SERVICE=name:port`);
/// None when it is not deployed.
pub fn idp_service() -> Option<(String, u16)> {
    let v = std::env::var("PORTUS_IDP_SERVICE").ok()?;
    let (name, port) = v.trim().rsplit_once(':')?;
    Some((name.to_string(), port.parse().ok()?))
}

/// The namespace IdentityProviders must live in (the controller's own).
pub fn portus_namespace() -> String {
    std::env::var("PORTUS_NAMESPACE").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "portus".into())
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What the spec says, checked: everything but the secrets.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidSpec {
    pub issuer: String,
    pub host: String,
    pub path: String,
    pub upstream_issuer: String,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    /// Upstream claims read only from its access token, or only from its
    /// userinfo, instead of its ID token.
    pub access_token_claims: Vec<String>,
    pub userinfo_claims: Vec<String>,
    pub access_token_audience: Option<String>,
    pub upstream_logout: Option<portus_types::idp::UpstreamLogout>,
    pub access_ttl: u64,
    pub id_ttl: u64,
    pub session_ttl: u64,
    pub refresh_ttl: u64,
    pub revalidate: bool,
    pub allowed_clients: AllowedClientsState,
    pub allowed_agents: AllowedClientsState,
    pub allowed_delegation: AllowedClientsState,
    /// Client ID Metadata Document hosts; empty: off.
    pub client_metadata_hosts: Vec<String>,
    /// Workload CA references, (kind, name).
    pub workload_ca_refs: Vec<(String, String)>,
    /// `(namespace, prefix)` SPIFFE id grants outside `/ns/`.
    pub spiffe_id_prefixes: Vec<(String, String)>,
}

/// Split an http(s) URL into (host[:port], path without trailing slash).
pub fn split_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    if rest.contains(['?', '#']) {
        return None;
    }
    let (host, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
    if host.is_empty() || host.contains(['@', ' ']) {
        return None;
    }
    let path = path.trim_end_matches('/');
    Some((host.to_ascii_lowercase(), if path.is_empty() { String::new() } else { format!("/{path}") }))
}

/// `upstream.oidc.logout`, validated.
fn upstream_logout(l: &crate::idp_types::UpstreamLogoutSpec) -> Result<portus_types::idp::UpstreamLogout, String> {
    match l.type_.as_str() {
        "EndSession" => Ok(portus_types::idp::UpstreamLogout::EndSession),
        other => Err(format!("upstream.oidc.logout.type must be EndSession, not {other:?}")),
    }
}

fn duration_secs(v: Option<&str>, default: u64, max: u64, what: &str) -> Result<u64, String> {
    let Some(v) = v else { return Ok(default) };
    let ms = parse_gateway_duration(v).ok_or_else(|| format!("{what} {v:?} is not a duration such as 1h or 30m"))?;
    let secs = ms / 1000;
    if secs == 0 || secs > max {
        return Err(format!("{what} must be between 1s and {max}s"));
    }
    Ok(secs)
}

/// A Gateway API duration: a sequence of `<n>h|m|s|ms`.
pub fn parse_gateway_duration(s: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut rest = s.trim();
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        let n: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let (unit, len) = if rest.starts_with("ms") {
            (1, 2)
        } else if rest.starts_with('s') {
            (1_000, 1)
        } else if rest.starts_with('m') {
            (60_000, 1)
        } else if rest.starts_with('h') {
            (3_600_000, 1)
        } else {
            return None;
        };
        total = total.checked_add(n.checked_mul(unit)?)?;
        rest = &rest[len..];
    }
    Some(total)
}

pub fn validate(spec: &IdentityProviderSpec) -> Result<ValidSpec, String> {
    let issuer = spec.issuer.trim_end_matches('/').to_string();
    let (host, path) = split_url(&issuer).ok_or_else(|| format!("issuer {:?} is not an http(s) URL without query or fragment", spec.issuer))?;
    if spec.parent_refs.is_empty() {
        return Err("parentRefs must name the Gateway listener that serves the issuer".into());
    }
    let up = &spec.upstream.oidc;
    let upstream_issuer = up.issuer.trim_end_matches('/').to_string();
    let upstream_parts = split_url(&upstream_issuer).ok_or_else(|| format!("upstream issuer {:?} is not an http(s) URL", up.issuer))?;
    // portus-idp fetches the upstream within the rules for user-named URLs;
    // refuse here what it would refuse at the first login.
    reqwest::Url::parse(&upstream_issuer)
        .map_err(|e| e.to_string())
        .and_then(|u| portus_types::jwks::check_url(&u))
        .map_err(|e| format!("upstream issuer: {e}"))?;
    if upstream_parts == (host.clone(), path.clone()) {
        return Err("the upstream issuer cannot be this issuer".into());
    }
    if up.client_id.is_empty() || up.client_secret_ref.name.is_empty() || up.client_secret_ref.key.is_empty() {
        return Err("upstream.oidc needs clientID and clientSecretRef (name and key)".into());
    }
    let mut scopes = vec!["openid".to_string()];
    for s in &up.scopes {
        if s.is_empty() || s.contains(' ') {
            return Err(format!("upstream scope {s:?} is not a single scope"));
        }
        if !scopes.contains(s) {
            scopes.push(s.clone());
        }
    }
    let groups_claim = spec.claims.as_ref().and_then(|c| c.groups.as_ref()).map_or_else(|| "groups".to_string(), |g| g.from.clone());
    if groups_claim.is_empty() {
        return Err("claims.groups.from names no claim".into());
    }
    let mut access_token_claims = Vec::new();
    let mut userinfo_claims = Vec::new();
    let mut place = |claim: &str, source: &str, field: &str| -> Result<(), String> {
        match source {
            "IDToken" => {}
            "AccessToken" => access_token_claims.push(claim.to_string()),
            "UserInfo" => userinfo_claims.push(claim.to_string()),
            other => return Err(format!("{field} {other:?} is not IDToken, AccessToken or UserInfo")),
        }
        Ok(())
    };
    if let Some(source) = spec.claims.as_ref().and_then(|c| c.groups.as_ref()).and_then(|g| g.source.as_deref()) {
        place(&groups_claim, source, "claims.groups.source")?;
    }
    for (claim, source) in spec.claims.as_ref().map(|c| &c.sources).into_iter().flatten() {
        if !portus_types::idp::USER_CLAIMS.contains(&claim.as_str()) {
            return Err(format!("claims.sources: {claim:?} is not a standard user claim (groups has claims.groups.source)"));
        }
        place(claim, source, &format!("claims.sources.{claim}"))?;
    }
    let access_token_audience = up.access_token_audience.clone().filter(|a| !a.is_empty());
    let upstream_logout = up.logout.as_ref().map(upstream_logout).transpose()?;
    let tokens = spec.tokens.clone().unwrap_or_default();
    let access_ttl = duration_secs(tokens.access_ttl.as_deref(), DEFAULT_ACCESS_TTL, MAX_TOKEN_TTL, "tokens.accessTTL")?;
    let id_ttl = duration_secs(tokens.id_ttl.as_deref(), DEFAULT_ID_TTL, MAX_TOKEN_TTL, "tokens.idTTL")?;
    let session_ttl = duration_secs(tokens.session_ttl.as_deref(), DEFAULT_SESSION_TTL, MAX_SESSION_TTL, "tokens.sessionTTL")?;
    let refresh_ttl = duration_secs(tokens.refresh_ttl.as_deref(), DEFAULT_REFRESH_TTL, MAX_REFRESH_TTL, "tokens.refreshTTL")?;
    let revalidate = up.revalidate_on_refresh.unwrap_or(true);
    let allowed_clients = allowed_namespaces(spec.allowed_clients.as_ref(), "allowedClients")?;
    let allowed_agents = allowed_namespaces(spec.allowed_agents.as_ref(), "allowedAgents")?;
    let allowed_delegation = allowed_namespaces(spec.allowed_delegation.as_ref(), "allowedDelegation")?;
    let client_metadata_hosts = match &spec.client_id_metadata_documents {
        None => Vec::new(),
        Some(c) if c.allowed_hosts.is_empty() => return Err("clientIDMetadataDocuments.allowedHosts must name at least one host (or \"*\")".into()),
        Some(c) => c.allowed_hosts.iter().map(|h| valid_host_pattern(h)).collect::<Result<_, _>>()?,
    };
    let workload_ca_refs = match &spec.workload_certificates {
        None => Vec::new(),
        Some(w) if w.ca_certificate_refs.is_empty() => return Err("workloadCertificates.caCertificateRefs must name at least one CA".into()),
        Some(w) => w
            .ca_certificate_refs
            .iter()
            .map(|r| match r.kind.as_str() {
                "ConfigMap" | "ClusterTrustBundle" if !r.name.is_empty() => Ok((r.kind.clone(), r.name.clone())),
                "ConfigMap" | "ClusterTrustBundle" => Err("workloadCertificates.caCertificateRefs: name is empty".to_string()),
                k => Err(format!("workloadCertificates.caCertificateRefs: kind {k:?} is not ConfigMap or ClusterTrustBundle")),
            })
            .collect::<Result<_, _>>()?,
    };
    let spiffe_id_prefixes = spec.workload_certificates.iter().flat_map(|w| &w.spiffe_id_prefixes).map(spiffe_id_prefix).collect::<Result<_, _>>()?;
    Ok(ValidSpec {
        issuer,
        host,
        path,
        upstream_issuer,
        scopes,
        groups_claim,
        access_token_claims,
        userinfo_claims,
        access_token_audience,
        upstream_logout,
        access_ttl,
        id_ttl,
        session_ttl,
        refresh_ttl,
        revalidate,
        allowed_clients,
        allowed_agents,
        allowed_delegation,
        client_metadata_hosts,
        workload_ca_refs,
        spiffe_id_prefixes,
    })
}

/// A `spiffeIDPrefixes` entry: a namespace and a well-formed SPIFFE id path
/// ending in `/`, outside `/ns/` (namespaced ids belong to their namespace).
fn spiffe_id_prefix(g: &crate::idp_types::SpiffeIdPrefix) -> Result<(String, String), String> {
    let field = "workloadCertificates.spiffeIDPrefixes";
    if !super::agent::dns_label(&g.namespace) {
        return Err(format!("{field}: namespace {:?} is not a namespace name", g.namespace));
    }
    let path = g.prefix.strip_suffix('/').and_then(super::agent::spiffe_path);
    match path {
        None => Err(format!("{field}: {:?} is not a SPIFFE id prefix such as spiffe://example.org/site/", g.prefix)),
        Some(p) if p == "ns" || p.starts_with("ns/") => Err(format!("{field}: {:?} is under /ns/; those ids belong to their own namespace", g.prefix)),
        Some(_) => Ok((g.namespace.clone(), g.prefix.clone())),
    }
}

/// Which namespaces an `allowed*` field lets in; absent means none.
fn allowed_namespaces(a: Option<&AllowedClients>, field: &str) -> Result<AllowedClientsState, String> {
    Ok(match a.map(|a| (a.namespaces.from.as_deref().unwrap_or("None"), &a.namespaces.selector)) {
        None | Some(("None", _)) => AllowedClientsState::None,
        Some(("Same", _)) => AllowedClientsState::Same,
        Some(("All", _)) => AllowedClientsState::All,
        Some(("Selector", Some(sel))) if !sel.match_labels.is_empty() => AllowedClientsState::Selector(sel.match_labels.clone()),
        Some(("Selector", _)) => return Err(format!("{field} from Selector needs selector.matchLabels")),
        Some((other, _)) => return Err(format!("{field}.namespaces.from {other:?} is not None, Same, Selector or All")),
    })
}

/// A host pattern for client id URLs: a lower-case DNS name, `*.` and a DNS
/// name, or `*`.
fn valid_host_pattern(h: &str) -> Result<String, String> {
    let h = h.trim().to_ascii_lowercase();
    let name = h.strip_prefix("*.").unwrap_or(&h);
    let dns = |n: &str| {
        !n.is_empty() && n.len() <= 253 && n.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !l.starts_with('-') && !l.ends_with('-'))
    };
    if h == "*" || dns(name) {
        Ok(h)
    } else {
        Err(format!("clientIDMetadataDocuments.allowedHosts entry {h:?} is not a host name, *.domain or *"))
    }
}

/// Whether a client in `client_ns` may register with an IdentityProvider in
/// `idp_ns`; `labels` are the client namespace's labels.
pub fn client_allowed(allowed: &AllowedClientsState, idp_ns: &str, client_ns: &str, labels: &BTreeMap<String, String>) -> bool {
    match allowed {
        AllowedClientsState::None => false,
        AllowedClientsState::Same => idp_ns == client_ns,
        AllowedClientsState::All => true,
        AllowedClientsState::Selector(want) => want.iter().all(|(k, v)| labels.get(k) == Some(v)),
    }
}

// ---- Signing keys ----

/// A new RSA-2048 key; its kid is derived from the public key.
/// The PEM CA certificates `refs` name: a ConfigMap in `namespace` (key
/// `ca.crt`) or a ClusterTrustBundle (`certificates.k8s.io` v1, else
/// v1beta1). Returns what resolved and why the rest did not.
async fn workload_cas(client: &kube::Client, namespace: &str, refs: &[(String, String)]) -> (Vec<String>, Vec<String>) {
    use k8s_openapi::api::core::v1::ConfigMap;
    use kube::api::{ApiResource, DynamicObject};
    use kube::core::GroupVersionKind;
    let mut cas = Vec::new();
    let mut errors = Vec::new();
    for (kind, name) in refs {
        let pem = if kind == "ConfigMap" {
            let api: Api<ConfigMap> = Api::namespaced(client.clone(), namespace);
            match api.get_opt(name).await {
                Ok(Some(cm)) => cm.data.as_ref().and_then(|d| d.get("ca.crt")).cloned().ok_or_else(|| format!("ConfigMap {name} has no key ca.crt")),
                Ok(None) => Err(format!("ConfigMap {name} not found")),
                Err(e) => Err(format!("ConfigMap {name}: {e}")),
            }
        } else {
            let mut found = Err(format!("ClusterTrustBundle {name} not found"));
            for version in ["v1", "v1beta1"] {
                let gvk = GroupVersionKind::gvk("certificates.k8s.io", version, "ClusterTrustBundle");
                let api: Api<DynamicObject> = Api::all_with(client.clone(), &ApiResource::from_gvk_with_plural(&gvk, "clustertrustbundles"));
                if let Ok(Some(o)) = api.get_opt(name).await {
                    found = o.data["spec"]["trustBundle"].as_str().map(str::to_string).ok_or_else(|| format!("ClusterTrustBundle {name} has no spec.trustBundle"));
                    break;
                }
            }
            found
        };
        match pem {
            Ok(p) if p.contains("-----BEGIN CERTIFICATE-----") => cas.push(p),
            Ok(_) => errors.push(format!("{kind} {name} holds no PEM certificate")),
            Err(e) => errors.push(e),
        }
    }
    (cas, errors)
}

/// ResolvedRefs=True: what resolved, so an operator can see the workload
/// CAs were read without reading logs.
fn resolved_message(workload_cas: usize) -> String {
    match workload_cas {
        0 => "Upstream secret and signing keys resolved".into(),
        1 => "Upstream secret, signing keys and 1 workload CA resolved".into(),
        n => format!("Upstream secret, signing keys and {n} workload CAs resolved"),
    }
}

pub fn generate_key(now: u64, sign_from: u64) -> Result<SigningKey, String> {
    let pair = KeyPair::generate(KeySize::Rsa2048).map_err(|_| "RSA key generation failed".to_string())?;
    let der = aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&pair).map_err(|_| "PKCS#8 encoding failed".to_string())?;
    let kid = kid_for(pair.public_key().modulus().big_endian_without_leading_zero());
    Ok(SigningKey { kid, pkcs8_b64: base64::engine::general_purpose::STANDARD.encode(der.as_ref()), created_unix: now, sign_from_unix: sign_from })
}

fn kid_for(modulus: &[u8]) -> String {
    let digest = Sha256::digest(modulus);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..12])
}

/// Bring the key list up to date at `now`. The first key signs at once; a
/// key older than [`ROTATE_AFTER_SECS`] gets a successor that signs
/// [`PUBLISH_AHEAD_SECS`] later; a key superseded for longer than
/// `max_token_ttl` is dropped. Returns whether anything changed.
pub fn rotate(
    keys: &mut Vec<SigningKey>,
    now: u64,
    max_token_ttl: u64,
    mut generate: impl FnMut(u64, u64) -> Result<SigningKey, String>,
) -> Result<bool, String> {
    let mut changed = false;
    match keys.iter().map(|k| k.created_unix).max() {
        None => {
            keys.push(generate(now, now)?);
            changed = true;
        }
        Some(newest) if now.saturating_sub(newest) >= ROTATE_AFTER_SECS => {
            keys.push(generate(now, now + PUBLISH_AHEAD_SECS)?);
            changed = true;
        }
        Some(_) => {}
    }
    let probe = Provider { keys: keys.clone(), ..Default::default() };
    if let Some(current) = probe.signing_key(now) {
        let since = current.sign_from_unix;
        let before = keys.len();
        keys.retain(|k| !(k.sign_from_unix < since && now >= since + max_token_ttl));
        changed |= keys.len() != before;
    }
    Ok(changed)
}

/// The public JWKS for a provider's keys.
pub fn keys_secret_name(idp: &str) -> String {
    format!("{idp}-signing-keys")
}

fn owner_ref(idp: &IdentityProvider) -> Option<OwnerReference> {
    Some(OwnerReference {
        api_version: IdentityProvider::api_version(&()).to_string(),
        kind: IdentityProvider::kind(&()).to_string(),
        name: idp.metadata.name.clone()?,
        uid: idp.metadata.uid.clone()?,
        controller: Some(true),
        block_owner_deletion: Some(true),
    })
}

/// Read, rotate and (if changed) write the provider's keys Secret.
/// The signing keys and the key portus-idp encrypts upstream refresh tokens
/// with, both kept in the `<name>-signing-keys` Secret.
async fn ensure_keys(api: &Api<Secret>, idp: &IdentityProvider, name: &str, max_token_ttl: u64) -> Result<(Vec<SigningKey>, String), String> {
    let secret_name = keys_secret_name(name);
    let existing = api.get_opt(&secret_name).await.map_err(|e| format!("reading Secret {secret_name}: {e}"))?;
    let mut keys: Vec<SigningKey> = existing
        .as_ref()
        .and_then(|s| s.data.as_ref()?.get("keys.json").cloned())
        .map(|b| serde_json::from_slice(&b.0).map_err(|e| format!("Secret {secret_name} keys.json: {e}")))
        .transpose()?
        .unwrap_or_default();
    let changed = rotate(&mut keys, now_unix(), max_token_ttl, generate_key)?;
    let stored_token_key = existing
        .as_ref()
        .and_then(|s| s.data.as_ref()?.get(TOKEN_KEY))
        .map(|b| base64::engine::general_purpose::STANDARD.encode(&b.0))
        .filter(|k| k.len() == 44);
    let token_key = stored_token_key.clone().unwrap_or_else(|| {
        let bytes: [u8; 32] = rand::random();
        base64::engine::general_purpose::STANDARD.encode(bytes)
    });
    if changed || existing.is_none() || stored_token_key.is_none() {
        let body = serde_json::to_vec(&keys).map_err(|e| e.to_string())?;
        let mut secret = existing.clone().unwrap_or_default();
        secret.metadata.name = Some(secret_name.clone());
        secret.metadata.namespace = idp.metadata.namespace.clone();
        secret.metadata.owner_references = owner_ref(idp).map(|o| vec![o]);
        secret.metadata.labels.get_or_insert_with(Default::default).insert("app.kubernetes.io/managed-by".into(), "portus-gateway".into());
        secret.type_ = Some("Opaque".into());
        let raw_token_key = base64::engine::general_purpose::STANDARD.decode(&token_key).map_err(|e| e.to_string())?;
        secret.data = Some(BTreeMap::from([("keys.json".to_string(), ByteString(body)), (TOKEN_KEY.to_string(), ByteString(raw_token_key))]));
        let result = if existing.is_some() {
            status::with_write_timeout("replace signing keys", api.replace(&secret_name, &PostParams::default(), &secret)).await
        } else {
            status::with_write_timeout("create signing keys", api.create(&PostParams::default(), &secret)).await
        };
        result.map_err(|e| format!("writing Secret {secret_name}: {e}"))?;
        log::info!("IdentityProvider {name}: signing keys now {:?}", keys.iter().map(|k| &k.kid).collect::<Vec<_>>());
    }
    Ok((keys, token_key))
}

/// The Secret key holding the 32-byte AES key for upstream refresh tokens.
const TOKEN_KEY: &str = "token.key";

/// The HTTPRoute sending the issuer to portus-idp.
pub fn issuer_route(idp: &IdentityProvider, valid: &ValidSpec, service: &(String, u16)) -> serde_json::Value {
    let name = idp.metadata.name.as_deref().unwrap_or_default();
    let namespace = idp.metadata.namespace.as_deref().unwrap_or_default();
    let parent_refs: Vec<serde_json::Value> = idp
        .spec
        .parent_refs
        .iter()
        .map(|p| {
            let mut v = serde_json::to_value(p).unwrap_or_default();
            if p.namespace.is_none() {
                v["namespace"] = json!(namespace);
            }
            v
        })
        .collect();
    let host = valid.host.split(':').next().unwrap_or_default();
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {
            "name": format!("idp-{name}"),
            "namespace": namespace,
            "labels": { "app.kubernetes.io/managed-by": "portus-gateway", "portus-gateway.dev/identity-provider": name },
            "ownerReferences": owner_ref(idp).map(|o| vec![o]).unwrap_or_default(),
        },
        "spec": {
            "parentRefs": parent_refs,
            "hostnames": [host],
            "rules": [{
                "matches": [{ "path": { "type": "PathPrefix", "value": if valid.path.is_empty() { "/" } else { valid.path.as_str() } } }],
                "backendRefs": [{ "name": service.0, "port": service.1 }],
            }],
        },
    })
}

/// Store the provider, its issuer's keys, and tell its clients and portus-idp.
/// The oldest IdentityProvider naming an issuer serves it: `Err` is the older
/// one serving it now, and nothing is stored; younger ones serving it yield.
pub fn publish(store: &ConfigStore, key: &NamespacedName, state: IdentityProviderState) -> Result<(), NamespacedName> {
    // The claim is checked here, not only before the reconcile's API calls:
    // two reconciles racing for one issuer must not both serve it.
    let _claims = store.idp.claims.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for younger in claim_issuer(store, key, &state.creation_timestamp, &state.issuer)? {
        release(store, &younger);
    }
    let jwks = state.provider.as_ref().and_then(|p| idp::public_jwks(&p.keys).ok());
    if let Some(prev) = store.idp.providers.get(key).map(|s| s.issuer.clone())
        && prev != state.issuer
    {
        release_issuer(store, &prev, key);
    }
    store.idp.issuers.insert(state.issuer.clone(), key.clone());
    let set = idp_key_set(&state.issuer);
    let keys_changed = store.policies.issuer_keys.get(&set).map(|k| k.jwks_json.clone()) != Some(jwks.clone());
    if keys_changed {
        let error = if jwks.is_none() { Some(format!("IdentityProvider {key} is not serving")) } else { None };
        store.policies.issuer_keys.insert(set, IssuerKeysState { issuer: state.issuer.clone(), jwks_json: jwks, error, fetched_at: std::time::Instant::now(), failures: 0 });
        store.notify_change();
    }
    if store.insert_and_notify(&store.idp.providers, key.clone(), state) {
        store.idp.changed.notify_one();
        store.publish(Event::IdentityProvider(key.clone()));
    }
    Ok(())
}

/// Why an `identityProviderRef` did not resolve, with the IdentityProviders
/// that do exist: people reach for the portus-idp Deployment's name.
pub fn not_found_message(store: &ConfigStore, missing: &NamespacedName) -> String {
    let mut known: Vec<String> = store.idp.providers.iter().map(|e| e.key().to_string()).collect();
    known.sort();
    let known = if known.is_empty() { "none".to_string() } else { known.join(", ") };
    format!(
        "identityProviderRef names IdentityProvider {missing}, which does not exist or is not accepted; accepted IdentityProviders: {known}. The ref names an IdentityProvider object (kubectl get identityproviders -A), not the portus-idp Deployment"
    )
}

/// An OIDCClient's or Agent's conditions when its `identityProviderRef`
/// does not resolve: not accepted, and `ResolvedRefs=False` saying why.
pub fn not_found_conditions(store: &ConfigStore, missing: &NamespacedName, generation: i64) -> Vec<Condition> {
    let msg = not_found_message(store, missing);
    vec![
        status::build_condition("Accepted", false, "IdentityProviderNotFound", &msg, generation),
        status::build_condition("ResolvedRefs", false, "IdentityProviderNotFound", &msg, generation),
    ]
}

/// Whether `me` (created at `created`) may serve `issuer`. The oldest
/// IdentityProvider naming an issuer serves it, ties going to the name:
/// `Err` is the older one `me` yields to, `Ok` the younger ones it displaces.
pub fn claim_issuer(store: &ConfigStore, me: &NamespacedName, created: &Option<Time>, issuer: &str) -> Result<Vec<NamespacedName>, NamespacedName> {
    let mut younger = Vec::new();
    for e in store.idp.providers.iter().filter(|e| e.key() != me && e.issuer == issuer) {
        if crate::policy_types::is_policy_winner(&e.creation_timestamp, e.key(), created, me) {
            return Err(e.key().clone());
        }
        younger.push(e.key().clone());
    }
    Ok(younger)
}

/// Eviction hook: the IdentityProvider is gone.
pub fn forget(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    let key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let _claims = store.idp.claims.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    release(store, &key)
}

/// Drop `key` and the issuer it serves. Hold `store.idp.claims`.
fn release(store: &ConfigStore, key: &NamespacedName) -> bool {
    let Some((_, gone)) = store.remove_and_notify(&store.idp.providers, key) else { return false };
    release_issuer(store, &gone.issuer, key);
    store.idp.changed.notify_one();
    store.publish(Event::IdentityProvider(key.clone()));
    true
}

/// Drop `issuer` and its keys if `owner` serves it: another IdentityProvider
/// may have taken it since.
fn release_issuer(store: &ConfigStore, issuer: &str, owner: &NamespacedName) {
    if store.idp.issuers.remove_if(issuer, |_, k| k == owner).is_some() {
        store.remove_and_notify(&store.policies.issuer_keys, &idp_key_set(issuer));
    }
}

/// IdentityProviders waiting for an issuer nobody serves: an
/// IdentityProvider's delete or issuer change frees its issuer for them.
pub fn waiting_for_an_issuer<'a>(store: &ConfigStore, idps: impl IntoIterator<Item = &'a IdentityProvider>) -> Vec<&'a IdentityProvider> {
    idps.into_iter()
        .filter(|idp| {
            let key = NamespacedName { namespace: idp.metadata.namespace.clone().unwrap_or_default(), name: idp.metadata.name.clone().unwrap_or_default() };
            !store.idp.providers.contains_key(&key) && validate(&idp.spec).is_ok_and(|v| !store.idp.issuers.contains_key(&v.issuer))
        })
        .collect()
}

/// A Conflicted IdentityProvider: it serves nothing, so its issuer route goes.
async fn conflicted(ctx: &ReconcileContext, key: &NamespacedName, older: &NamespacedName, issuer: &str, generation: i64) -> Vec<Condition> {
    forget(&ctx.store, &key.namespace, &key.name);
    let routes: Api<crate::gateway_types::HTTPRoute> = Api::namespaced(ctx.client.clone(), &key.namespace);
    match status::with_write_timeout("delete issuer route", routes.delete(&format!("idp-{}", key.name), &DeleteParams::default())).await {
        Ok(_) => {}
        Err(kube::Error::Api(e)) if e.code == 404 => {}
        Err(e) => log::warn!("IdentityProvider {key}: deleting HTTPRoute idp-{}: {e}", key.name),
    }
    let msg = format!("IdentityProvider {older} already serves issuer {issuer}; the oldest IdentityProvider naming an issuer serves it");
    vec![status::build_condition("Accepted", false, "Conflicted", &msg, generation)]
}

pub async fn reconcile_identity_provider(idp: Arc<IdentityProvider>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    let name = idp.metadata.name.clone().ok_or_else(|| ReconcileError::MissingField("metadata.name".into()))?;
    let namespace = idp.metadata.namespace.clone().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".into()))?;
    let generation = idp.metadata.generation.unwrap_or(0);
    let key = NamespacedName { namespace: namespace.clone(), name: name.clone() };
    let cond = |t: &str, ok: bool, reason: &str, msg: &str| status::build_condition(t, ok, reason, msg, generation);

    let claim = validate(&idp.spec).map(|v| claim_issuer(&ctx.store, &key, &idp.metadata.creation_timestamp, &v.issuer));
    let conditions: Vec<Condition> = match validate(&idp.spec) {
        Err(why) => {
            forget(&ctx.store, &namespace, &name);
            vec![cond("Accepted", false, "Invalid", &why)]
        }
        Ok(_) if namespace != portus_namespace() => {
            forget(&ctx.store, &namespace, &name);
            let msg = format!("IdentityProviders must live in the {} namespace, where portus-idp runs", portus_namespace());
            vec![cond("Accepted", false, "WrongNamespace", &msg)]
        }
        Ok(valid) if let Ok(Err(older)) = &claim => conflicted(&ctx, &key, older, &valid.issuer, generation).await,
        Ok(valid) => {
            let secrets: Api<Secret> = Api::namespaced(ctx.client.clone(), &namespace);
            let up = &idp.spec.upstream.oidc;
            let upstream_secret = match secrets.get_opt(&up.client_secret_ref.name).await {
                Ok(Some(s)) => s
                    .data
                    .as_ref()
                    .and_then(|d| d.get(&up.client_secret_ref.key))
                    .and_then(|b| String::from_utf8(b.0.clone()).ok())
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| format!("Secret {} has no key {}", up.client_secret_ref.name, up.client_secret_ref.key)),
                Ok(None) => Err(format!("Secret {} not found", up.client_secret_ref.name)),
                Err(e) => return Err(e.into()),
            };
            let max_ttl = valid.access_ttl.max(valid.id_ttl);
            let keys = ensure_keys(&secrets, &idp, &name, max_ttl).await;
            let (cas, ca_errors) = workload_cas(&ctx.client, &namespace, &valid.workload_ca_refs).await;
            let mut conditions = vec![cond("Accepted", true, "Accepted", "IdentityProvider accepted")];
            let provider = match (&upstream_secret, &keys) {
                (Ok(secret), Ok((keys, token_key))) => {
                    // Workload CAs that do not resolve stop certificate logins only.
                    conditions.push(match ca_errors.is_empty() {
                        true => cond("ResolvedRefs", true, "ResolvedRefs", &resolved_message(cas.len())),
                        false => cond("ResolvedRefs", false, "InvalidRef", &format!("workloadCertificates: {}", ca_errors.join("; "))),
                    });
                    Some(Provider {
                        key: key.to_string(),
                        issuer: valid.issuer.clone(),
                        upstream: Upstream {
                            issuer: valid.upstream_issuer.clone(),
                            client_id: up.client_id.clone(),
                            client_secret: secret.clone(),
                            scopes: valid.scopes.clone(),
                            revalidate: valid.revalidate,
                            access_token_claims: valid.access_token_claims.clone(),
                            userinfo_claims: valid.userinfo_claims.clone(),
                            access_token_audience: valid.access_token_audience.clone(),
                            logout: valid.upstream_logout.clone(),
                        },
                        groups_claim: valid.groups_claim.clone(),
                        access_ttl_secs: valid.access_ttl,
                        id_ttl_secs: valid.id_ttl,
                        session_ttl_secs: valid.session_ttl,
                        refresh_ttl_secs: valid.refresh_ttl,
                        token_key_b64: token_key.clone(),
                        keys: keys.clone(),
                        clients: Vec::new(),
                        client_metadata_hosts: valid.client_metadata_hosts.clone(),
                        agents: Vec::new(),
                        workload_cas: cas,
                    })
                }
                (Err(why), _) | (_, Err(why)) => {
                    conditions.push(cond("ResolvedRefs", false, "InvalidRef", why));
                    None
                }
            };
            match idp_service() {
                Some(service) => {
                    let route = issuer_route(&idp, &valid, &service);
                    let routes: Api<crate::gateway_types::HTTPRoute> = Api::namespaced(ctx.client.clone(), &namespace);
                    let params = PatchParams::apply("portus-controller").force();
                    match status::with_write_timeout("apply issuer route", routes.patch(&format!("idp-{name}"), &params, &Patch::Apply(&route))).await {
                        Ok(_) => conditions.push(cond("Programmed", provider.is_some(), if provider.is_some() { "Programmed" } else { "Pending" }, &format!("Served by HTTPRoute idp-{name}"))),
                        Err(e) => {
                            log::warn!("IdentityProvider {key}: writing HTTPRoute idp-{name}: {e}");
                            conditions.push(cond("Programmed", false, "RouteError", &format!("writing HTTPRoute idp-{name}: {e}")));
                        }
                    }
                }
                None => conditions.push(cond("Programmed", false, "NotDeployed", "portus-idp is not deployed (chart value idp.enabled)")),
            }
            let state = IdentityProviderState {
                issuer: valid.issuer.clone(),
                creation_timestamp: idp.metadata.creation_timestamp.clone(),
                provider,
                allowed_clients: valid.allowed_clients.clone(),
                allowed_agents: valid.allowed_agents.clone(),
                allowed_delegation: valid.allowed_delegation.clone(),
                spiffe_id_prefixes: valid.spiffe_id_prefixes.clone(),
            };
            match publish(&ctx.store, &key, state) {
                Ok(()) => conditions,
                // An older IdentityProvider took the issuer during the API calls above.
                Err(older) => conflicted(&ctx, &key, &older, &valid.issuer, generation).await,
            }
        }
    };

    let current: Vec<Condition> = idp.status.as_ref().map(|s| s.conditions.clone()).unwrap_or_default();
    let desired_status = json!({
        "apiVersion": IdentityProvider::api_version(&()),
        "kind": "IdentityProvider",
        "metadata": { "name": name, "namespace": namespace },
        "status": { "conditions": conditions.iter().map(status_json).collect::<Vec<_>>() }
    });
    let api: Api<IdentityProvider> = Api::namespaced(ctx.client.clone(), &namespace);
    status::patch_status_if_changed(&api, &name, desired_status, &current, &conditions).await?;
    Ok(Action::requeue(REFRESH_INTERVAL))
}

/// The status an OIDCClient or Agent is applied with. `id_field` is left out,
/// never `null`, while the object is not registered: the schema types it as a
/// string, so `null` fails the whole write (422) and the refusal never shows;
/// server-side apply drops the field this manager no longer sets.
pub fn registration_status<K: Resource<DynamicType = ()>>(
    namespace: &str,
    name: &str,
    id_field: &str,
    id: Option<&str>,
    conditions: &[Condition],
) -> serde_json::Value {
    let mut status = serde_json::Map::new();
    if let Some(id) = id {
        status.insert(id_field.to_string(), json!(id));
    }
    status.insert("conditions".to_string(), json!(conditions.iter().map(status_json).collect::<Vec<_>>()));
    json!({
        "apiVersion": K::api_version(&()),
        "kind": K::kind(&()),
        "metadata": { "name": name, "namespace": namespace },
        "status": status,
    })
}

pub fn status_json(c: &Condition) -> serde_json::Value {
    json!({
        "type": c.type_,
        "status": c.status,
        "reason": c.reason,
        "message": c.message,
        "observedGeneration": c.observed_generation,
        "lastTransitionTime": c.last_transition_time.0.to_string(),
    })
}

// ---- portus-idp's configuration ----

/// What portus-idp serves: every provider that can serve, with its clients.
pub fn build_config(store: &ConfigStore) -> IdpConfig {
    let mut providers: Vec<Provider> = store
        .idp.providers
        .iter()
        .filter_map(|e| {
            let mut p = e.value().provider.clone()?;
            let idp_key = e.key().clone();
            p.clients = store.idp.oidc_clients.iter().filter(|c| c.identity_provider == idp_key).map(|c| c.client.clone()).collect();
            p.clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));
            let holders = super::agent::subject_audience_holders(store, &idp_key, None);
            p.agents = store.idp.agents.iter().filter(|a| a.identity_provider == idp_key && a.enabled).map(|a| a.agent.clone()).collect();
            // portus-idp sees each subject audience on its holder only.
            for a in &mut p.agents {
                if let Some(d) = a.delegation.as_mut() {
                    d.subject_audiences.retain(|url| holders.get(url).is_some_and(|h| h.id == a.id));
                }
            }
            p.agents.sort_by(|a, b| a.id.cmp(&b.id));
            Some(p)
        })
        .collect();
    providers.sort_by(|a, b| a.key.cmp(&b.key));
    IdpConfig { providers }
}

pub const CONFIG_SECRET: &str = "portus-idp-config";

/// Write portus-idp's configuration Secret whenever what it serves changes.
pub async fn bundle_loop(store: Arc<ConfigStore>, client: kube::Client) {
    if idp_service().is_none() {
        return;
    }
    let namespace = portus_namespace();
    let api: Api<Secret> = Api::namespaced(client, &namespace);
    let mut last: Option<Vec<u8>> = None;
    loop {
        let body = match serde_json::to_vec(&build_config(&store)) {
            Ok(b) => b,
            Err(e) => {
                log::error!("portus-idp config: {e}");
                Vec::new()
            }
        };
        if last.as_ref() != Some(&body) {
            let secret = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": CONFIG_SECRET, "namespace": namespace, "labels": { "app.kubernetes.io/managed-by": "portus-gateway" } },
                "type": "Opaque",
                "data": { "config.json": base64::engine::general_purpose::STANDARD.encode(&body) },
            });
            let params = PatchParams::apply("portus-controller").force();
            match status::with_write_timeout("write portus-idp config", api.patch(CONFIG_SECRET, &params, &Patch::Apply(&secret))).await {
                Ok(_) => last = Some(body),
                Err(e) => {
                    log::warn!("writing Secret {CONFIG_SECRET}: {e}; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            }
        }
        // Wake on a change; re-check every few minutes regardless.
        let _ = tokio::time::timeout(Duration::from_secs(300), store.idp.changed.notified()).await;
        // Coalesce a burst of changes into one write.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idp_types::{AllowedNamespaces, LabelSelector, SecretKeyRef, TokensSpec, UpstreamOidcSpec, UpstreamSpec};

    pub(crate) fn spec() -> IdentityProviderSpec {
        IdentityProviderSpec {
            parent_refs: vec![crate::gateway_types::ParentReference { name: "shared".into(), section_name: Some("https".into()), ..Default::default() }],
            issuer: "https://Login.Example.com/".into(),
            upstream: UpstreamSpec {
                oidc: UpstreamOidcSpec {
                    issuer: "https://example.okta.com".into(),
                    client_id: "0oa1".into(),
                    client_secret_ref: SecretKeyRef { name: "okta".into(), key: "secret".into() },
                    scopes: vec!["email".into(), "groups".into(), "email".into()],
                    revalidate_on_refresh: None,
                    access_token_audience: None,
                    logout: None,
                },
            },
            ..Default::default()
        }
    }

    /// A refused OIDCClient or Agent wrote `"clientID": null`, which the CRD
    /// schema (a string) rejects with 422: the refusal never reached status.
    /// The apply body names the version the Api writes to, or the API server
    /// refuses it.
    #[test]
    fn an_unregistered_object_s_status_leaves_the_id_out_rather_than_null() {
        fn check<K: Resource<DynamicType = ()>>(field: &str) {
            let refused = vec![status::build_condition("Accepted", false, "NoIdentityProvider", "not found", 2)];
            let kind = K::kind(&()).to_string();
            let body = registration_status::<K>("apps", "web", field, None, &refused);
            assert!(body["status"].get(field).is_none(), "{kind}: {body}");
            assert_eq!(body["status"]["conditions"][0]["reason"], "NoIdentityProvider");
            assert_eq!((body["kind"].as_str(), body["metadata"]["namespace"].as_str()), (Some(kind.as_str()), Some("apps")));
            assert_eq!(body["apiVersion"], "portus-gateway.dev/v1beta1", "{kind}");
            let body = registration_status::<K>("apps", "web", field, Some("apps.web"), &refused);
            assert_eq!(body["status"][field], "apps.web");
        }
        check::<crate::idp_types::OIDCClient>("clientID");
        check::<crate::idp_types::Agent>("agentID");
    }

    #[test]
    fn upstream_logout_takes_endsession_only() {
        use crate::idp_types::UpstreamLogoutSpec;
        use portus_types::idp::UpstreamLogout;
        let with = |t: &str| {
            let mut s = spec();
            s.upstream.oidc.logout = Some(UpstreamLogoutSpec { type_: t.into() });
            validate(&s)
        };
        assert_eq!(validate(&spec()).unwrap().upstream_logout, None);
        assert_eq!(with("EndSession").unwrap().upstream_logout, Some(UpstreamLogout::EndSession));
        let e = with("Redirect").unwrap_err();
        assert!(e.contains("must be EndSession"), "{e}");
    }

    #[test]
    fn a_valid_spec_gets_defaults_and_openid_is_always_asked_for() {
        let v = validate(&spec()).unwrap();
        assert_eq!(v.issuer, "https://Login.Example.com");
        assert_eq!((v.host.as_str(), v.path.as_str()), ("login.example.com", ""));
        assert_eq!(v.scopes, ["openid", "email", "groups"], "openid first, duplicates dropped");
        assert_eq!((v.access_ttl, v.id_ttl, v.session_ttl), (3600, 3600, 8 * 3600));
        assert_eq!((v.refresh_ttl, v.revalidate), (30 * 86_400, true), "refresh families last 30 days and re-ask the upstream");
        assert_eq!(v.groups_claim, "groups");
        assert!(v.access_token_claims.is_empty(), "groups come from the ID token by default");
        assert_eq!(v.allowed_clients, AllowedClientsState::None, "no namespace may register clients until the owner says so");
    }

    #[test]
    fn groups_can_come_from_the_upstream_access_token() {
        use crate::idp_types::{ClaimFrom, ClaimsSpec};
        let with = |source: &str| IdentityProviderSpec { claims: Some(ClaimsSpec { groups: Some(ClaimFrom { from: "roles".into(), source: Some(source.into()) }), ..Default::default() }), ..spec() };
        let v = validate(&with("AccessToken")).unwrap();
        assert_eq!((v.groups_claim.as_str(), v.access_token_claims.as_slice()), ("roles", ["roles".to_string()].as_slice()));
        assert!(validate(&with("IDToken")).unwrap().access_token_claims.is_empty());
        assert!(validate(&with("Userinfo")).unwrap_err().contains("IDToken, AccessToken or UserInfo"));
        assert_eq!(validate(&with("UserInfo")).unwrap().userinfo_claims, ["roles"]);
    }

    #[test]
    fn each_standard_claim_can_name_its_source() {
        use crate::idp_types::ClaimsSpec;
        let with = |pairs: &[(&str, &str)]| {
            let mut s = spec();
            s.claims = Some(ClaimsSpec { groups: None, sources: pairs.iter().map(|(c, v)| (c.to_string(), v.to_string())).collect() });
            s
        };
        let v = validate(&with(&[("email", "AccessToken"), ("name", "UserInfo"), ("locale", "IDToken")])).unwrap();
        assert_eq!((v.access_token_claims.as_slice(), v.userinfo_claims.as_slice()), (["email".to_string()].as_slice(), ["name".to_string()].as_slice()));
        assert!(validate(&with(&[("sub", "AccessToken")])).unwrap_err().contains("not a standard user claim"), "identity claims are never re-sourced");
        assert!(validate(&with(&[("email", "Header")])).unwrap_err().contains("claims.sources.email"));
        let mut aud = spec();
        aud.upstream.oidc.access_token_audience = Some("client_env".into());
        assert_eq!(validate(&aud).unwrap().access_token_audience.as_deref(), Some("client_env"));
    }

    #[test]
    fn invalid_specs_say_what_is_wrong() {
        let bad = |f: &dyn Fn(&mut IdentityProviderSpec)| {
            let mut s = spec();
            f(&mut s);
            validate(&s).unwrap_err()
        };
        assert!(bad(&|s| s.issuer = "login.example.com".into()).contains("not an http(s) URL"));
        assert!(bad(&|s| s.issuer = "https://login.example.com/?x=1".into()).contains("query"));
        assert!(bad(&|s| s.parent_refs.clear()).contains("parentRefs"));
        assert!(bad(&|s| s.upstream.oidc.issuer = "https://login.example.com".into()).contains("cannot be this issuer"));
        for issuer in ["http://dex.example.com", "https://169.254.169.254", "http://10.0.0.7:5556"] {
            assert!(bad(&|s| s.upstream.oidc.issuer = issuer.into()).starts_with("upstream issuer: "), "{issuer}");
        }
        let mut in_cluster = spec();
        in_cluster.upstream.oidc.issuer = "http://dex.auth.svc:5556".into();
        assert!(validate(&in_cluster).is_ok(), "plain http to a Service is allowed");
        assert!(bad(&|s| s.upstream.oidc.client_secret_ref.key = String::new()).contains("clientSecretRef"));
        assert!(bad(&|s| s.upstream.oidc.scopes = vec!["a b".into()]).contains("single scope"));
        assert!(bad(&|s| s.tokens = Some(TokensSpec { access_ttl: Some("2d".into()), ..Default::default() })).contains("accessTTL"));
        assert!(bad(&|s| s.tokens = Some(TokensSpec { id_ttl: Some("25h".into()), ..Default::default() })).contains("between"));
        assert!(bad(&|s| s.allowed_clients = Some(AllowedClients { namespaces: AllowedNamespaces { from: Some("Selector".into()), selector: None } })).contains("matchLabels"));
    }

    #[test]
    fn resolved_refs_says_how_many_workload_cas_were_read() {
        assert_eq!(resolved_message(0), "Upstream secret and signing keys resolved");
        assert!(resolved_message(1).contains("1 workload CA resolved"));
        assert!(resolved_message(2).contains("2 workload CAs"));
    }

    #[test]
    fn workload_cas_are_configmaps_or_cluster_trust_bundles() {
        use crate::idp_types::{CaCertificateRef, WorkloadCertificatesSpec};
        assert!(validate(&spec()).unwrap().workload_ca_refs.is_empty(), "off unless set");
        let with = |refs: Vec<CaCertificateRef>| IdentityProviderSpec { workload_certificates: Some(WorkloadCertificatesSpec { ca_certificate_refs: refs, ..Default::default() }), ..spec() };
        let r = |kind: &str, name: &str| CaCertificateRef { kind: kind.into(), name: name.into() };
        let v = validate(&with(vec![r("ConfigMap", "workload-ca"), r("ClusterTrustBundle", "agentkit-workload-ca")])).unwrap();
        assert_eq!(v.workload_ca_refs, vec![("ConfigMap".into(), "workload-ca".into()), ("ClusterTrustBundle".into(), "agentkit-workload-ca".into())]);
        assert!(validate(&with(vec![])).unwrap_err().contains("at least one"));
        assert!(validate(&with(vec![r("Secret", "x")])).unwrap_err().contains("kind"));
        assert!(validate(&with(vec![r("ConfigMap", "")])).unwrap_err().contains("name"));
    }

    #[test]
    fn spiffe_id_prefixes_are_namespaced_grants_outside_ns() {
        use crate::idp_types::{CaCertificateRef, SpiffeIdPrefix, WorkloadCertificatesSpec};
        assert!(validate(&spec()).unwrap().spiffe_id_prefixes.is_empty(), "none unless set");
        let with = |grants: Vec<(&str, &str)>| IdentityProviderSpec {
            workload_certificates: Some(WorkloadCertificatesSpec {
                ca_certificate_refs: vec![CaCertificateRef { kind: "ClusterTrustBundle".into(), name: "agentkit-workload-ca".into() }],
                spiffe_id_prefixes: grants.into_iter().map(|(ns, p)| SpiffeIdPrefix { namespace: ns.into(), prefix: p.into() }).collect(),
            }),
            ..spec()
        };
        let v = validate(&with(vec![("agentkit", "spiffe://agentkit.qumulo.com/site/")])).unwrap();
        assert_eq!(v.spiffe_id_prefixes, vec![("agentkit".to_string(), "spiffe://agentkit.qumulo.com/site/".to_string())]);
        for (ns, prefix, why) in [
            ("agentkit", "spiffe://agentkit.qumulo.com/site", "must end in /, or site would also grant sites-*"),
            ("agentkit", "spiffe://agentkit.qumulo.com/", "the whole trust domain"),
            ("agentkit", "spiffe://agentkit.qumulo.com/ns/other/", "another namespace's ids"),
            ("agentkit", "spiffe://agentkit.qumulo.com/ns/", "every namespace's ids"),
            ("agentkit", "spiffe://Agentkit.qumulo.com/site/", "not a SPIFFE trust domain"),
            ("agentkit", "https://agentkit.qumulo.com/site/", "not SPIFFE"),
            ("", "spiffe://agentkit.qumulo.com/site/", "no namespace"),
            ("Agentkit", "spiffe://agentkit.qumulo.com/site/", "not a namespace name"),
        ] {
            let e = validate(&with(vec![(ns, prefix)])).unwrap_err();
            assert!(e.contains("spiffeIDPrefixes"), "{prefix} ({why}): {e}");
        }
    }

    #[test]
    fn client_metadata_documents_are_off_unless_hosts_are_named() {
        assert!(validate(&spec()).unwrap().client_metadata_hosts.is_empty());
        let mut sp = spec();
        sp.client_id_metadata_documents = Some(crate::idp_types::ClientMetadataDocumentsSpec { allowed_hosts: vec!["Claude.AI".into(), "*.example.com".into(), "*".into()] });
        assert_eq!(validate(&sp).unwrap().client_metadata_hosts, ["claude.ai", "*.example.com", "*"]);
        for bad in [vec![], vec!["https://claude.ai".to_string()], vec!["a..b".to_string()], vec!["*.".to_string()]] {
            sp.client_id_metadata_documents = Some(crate::idp_types::ClientMetadataDocumentsSpec { allowed_hosts: bad.clone() });
            assert!(validate(&sp).unwrap_err().contains("allowedHosts"), "{bad:?}");
        }
    }

    #[test]
    fn refresh_lifetime_is_capped_and_revalidation_can_be_turned_off() {
        let mut sp = spec();
        sp.tokens = Some(TokensSpec { refresh_ttl: Some("2160h".into()), ..Default::default() });
        sp.upstream.oidc.revalidate_on_refresh = Some(false);
        let v = validate(&sp).unwrap();
        assert_eq!((v.refresh_ttl, v.revalidate), (90 * 86_400, false));
        sp.tokens = Some(TokensSpec { refresh_ttl: Some("2161h".into()), ..Default::default() });
        assert!(validate(&sp).unwrap_err().contains("tokens.refreshTTL"));
    }

    #[test]
    fn issuer_paths_are_kept_without_a_trailing_slash() {
        assert_eq!(split_url("https://h.example:8443/corp/"), Some(("h.example:8443".into(), "/corp".into())));
        assert_eq!(split_url("http://h"), Some(("h".into(), String::new())));
        assert_eq!(split_url("ftp://h"), None);
        assert_eq!(split_url("https://user@h"), None);
    }

    #[test]
    fn durations_compose_like_gateway_api_durations() {
        assert_eq!(parse_gateway_duration("1h30m"), Some(5_400_000));
        assert_eq!(parse_gateway_duration("90s"), Some(90_000));
        assert_eq!(parse_gateway_duration("500ms"), Some(500));
        assert_eq!(parse_gateway_duration("1d"), None);
        assert_eq!(parse_gateway_duration(""), None);
        assert_eq!(parse_gateway_duration("h"), None);
    }

    #[test]
    fn clients_are_allowed_only_from_namespaces_the_owner_names() {
        let labels = BTreeMap::from([("idp".to_string(), "corp".to_string())]);
        assert!(!client_allowed(&AllowedClientsState::None, "portus", "portus", &labels));
        assert!(client_allowed(&AllowedClientsState::Same, "portus", "portus", &labels));
        assert!(!client_allowed(&AllowedClientsState::Same, "portus", "notes", &labels));
        assert!(client_allowed(&AllowedClientsState::All, "portus", "notes", &BTreeMap::new()));
        let sel = AllowedClientsState::Selector(labels.clone());
        assert!(client_allowed(&sel, "portus", "notes", &labels));
        assert!(!client_allowed(&sel, "portus", "notes", &BTreeMap::new()));
        let spec = IdentityProviderSpec {
            allowed_clients: Some(AllowedClients {
                namespaces: AllowedNamespaces { from: Some("Selector".into()), selector: Some(LabelSelector { match_labels: labels.clone() }) },
            }),
            ..spec()
        };
        assert_eq!(validate(&spec).unwrap().allowed_clients, sel);
    }

    fn fake(now: u64, from: u64) -> Result<SigningKey, String> {
        Ok(SigningKey { kid: format!("k{now}"), pkcs8_b64: String::new(), created_unix: now, sign_from_unix: from })
    }

    #[test]
    fn the_first_key_signs_at_once_and_a_successor_is_published_an_hour_early() {
        let mut keys = Vec::new();
        assert!(rotate(&mut keys, 1_000, 3_600, fake).unwrap());
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].sign_from_unix, 1_000);
        assert!(!rotate(&mut keys, 1_000 + ROTATE_AFTER_SECS - 1, 3_600, fake).unwrap(), "nothing to do before 30 days");
        let t = 1_000 + ROTATE_AFTER_SECS;
        assert!(rotate(&mut keys, t, 3_600, fake).unwrap());
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1].sign_from_unix, t + PUBLISH_AHEAD_SECS);
        let p = Provider { keys: keys.clone(), ..Default::default() };
        assert_eq!(p.signing_key(t + 10).unwrap().kid, "k1000", "the old key signs until the new one's hour is up");
        assert_eq!(p.signing_key(t + PUBLISH_AHEAD_SECS).unwrap().kid, format!("k{t}"));
    }

    #[test]
    fn a_superseded_key_stays_published_until_its_tokens_have_expired() {
        let mut keys = Vec::new();
        rotate(&mut keys, 0, 3_600, fake).unwrap();
        let t = ROTATE_AFTER_SECS;
        rotate(&mut keys, t, 3_600, fake).unwrap();
        let switched = t + PUBLISH_AHEAD_SECS;
        assert!(!rotate(&mut keys, switched + 3_599, 3_600, fake).unwrap());
        assert_eq!(keys.len(), 2, "tokens signed just before the switch are still valid");
        assert!(rotate(&mut keys, switched + 3_600, 3_600, fake).unwrap());
        assert_eq!(keys.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(), [format!("k{t}")]);
    }

    #[test]
    fn a_generated_key_publishes_as_an_rs256_jwk_that_jsonwebtoken_reads() {
        let key = generate_key(5, 5).unwrap();
        let jwks: serde_json::Value = serde_json::from_str(&idp::public_jwks(std::slice::from_ref(&key)).unwrap()).unwrap();
        let jwk = &jwks["keys"][0];
        assert_eq!((jwk["kty"].as_str(), jwk["alg"].as_str(), jwk["kid"].as_str()), (Some("RSA"), Some("RS256"), Some(key.kid.as_str())));
        assert_eq!(jwk["e"], "AQAB");
        let set: jsonwebtoken::jwk::JwkSet = serde_json::from_value(jwks.clone()).unwrap();
        assert!(jsonwebtoken::DecodingKey::from_jwk(&set.keys[0]).is_ok());
    }

    #[test]
    fn the_issuer_route_sends_the_issuer_host_and_path_to_portus_idp() {
        let mut idp = IdentityProvider::new("corp", spec());
        idp.metadata.namespace = Some("portus".into());
        idp.metadata.uid = Some("u1".into());
        let mut s = spec();
        s.issuer = "https://login.example.com:8443/corp".into();
        let v = validate(&s).unwrap();
        let route = issuer_route(&idp, &v, &("portus-idp".into(), 8080));
        assert_eq!(route["metadata"]["name"], "idp-corp");
        assert_eq!(route["metadata"]["ownerReferences"][0]["uid"], "u1");
        assert_eq!(route["spec"]["parentRefs"][0]["namespace"], "portus", "defaults to the IdentityProvider's namespace");
        assert_eq!(route["spec"]["hostnames"][0], "login.example.com", "no port in a hostname");
        assert_eq!(route["spec"]["rules"][0]["matches"][0]["path"]["value"], "/corp");
        assert_eq!(route["spec"]["rules"][0]["backendRefs"][0], json!({"name": "portus-idp", "port": 8080}));
    }

    fn state(issuer: &str, keys: Vec<SigningKey>) -> IdentityProviderState {
        IdentityProviderState {
            issuer: issuer.into(),
            provider: Some(Provider { key: "portus/corp".into(), issuer: issuer.into(), keys, ..Default::default() }),
            allowed_clients: AllowedClientsState::All,
            ..Default::default()
        }
    }

    #[test]
    fn an_issuer_s_keys_reach_the_store_without_a_fetch_and_leave_with_it() {
        let store = ConfigStore::new();
        let key = NamespacedName { namespace: "portus".into(), name: "corp".into() };
        let mut rx = store.events.subscribe();
        publish(&store, &key, state("https://login.example.com", vec![generate_key(1, 1).unwrap()])).unwrap();
        let held = store.policies.issuer_keys.get(&idp_key_set("https://login.example.com")).unwrap().clone();
        assert!(held.jwks_json.as_deref().is_some_and(portus_types::jwks::looks_like_jwks));
        assert_eq!(store.idp.issuers.get("https://login.example.com").map(|k| k.clone()), Some(key.clone()));
        assert_eq!(rx.try_recv().unwrap(), Event::IdentityProvider(key.clone()));

        // An issuer that cannot serve publishes no keys: its routes refuse everything.
        let mut down = state("https://login.example.com", Vec::new());
        down.provider = None;
        publish(&store, &key, down).unwrap();
        assert!(store.policies.issuer_keys.get(&idp_key_set("https://login.example.com")).unwrap().jwks_json.is_none());

        assert!(forget(&store, "portus", "corp"));
        assert!(store.policies.issuer_keys.get(&idp_key_set("https://login.example.com")).is_none());
        assert!(store.idp.issuers.is_empty());
    }

    /// The review of S-3: two IdentityProviders naming one issuer: the
    /// oldest serves it (ties to the name), the other is refused or yields.
    #[test]
    fn the_oldest_identity_provider_naming_an_issuer_serves_it() {
        let at = |s: i64| Some(Time(k8s_openapi::jiff::Timestamp::from_second(s).unwrap()));
        let key = |n: &str| NamespacedName { namespace: "portus".into(), name: n.into() };
        let store = ConfigStore::new();
        let mut held = state("https://login.example.com", Vec::new());
        held.creation_timestamp = at(2_000);
        publish(&store, &key("b"), held).unwrap();
        let issuer = "https://login.example.com";
        assert_eq!(claim_issuer(&store, &key("c"), &at(3_000), issuer), Err(key("b")), "younger: refused");
        assert_eq!(claim_issuer(&store, &key("c"), &at(2_000), issuer), Err(key("b")), "same age: the name decides");
        assert_eq!(claim_issuer(&store, &key("a"), &at(2_000), issuer), Ok(vec![key("b")]), "same age, earlier name: b yields");
        assert_eq!(claim_issuer(&store, &key("a"), &at(1_000), issuer), Ok(vec![key("b")]), "older: b yields");
        assert_eq!(claim_issuer(&store, &key("b"), &at(2_000), issuer), Ok(vec![]), "itself is no rival");
        assert_eq!(claim_issuer(&store, &key("c"), &at(3_000), "https://other.example.com"), Ok(vec![]));
    }

    /// The review of S-3 (round 2): two reconciles racing for one issuer.
    /// The younger cannot take it at publish, and its forget or issuer
    /// change leaves the older one's issuer and keys alone.
    #[test]
    fn a_younger_identity_provider_cannot_take_or_drop_an_older_one_s_issuer() {
        let at = |s: i64| Some(Time(k8s_openapi::jiff::Timestamp::from_second(s).unwrap()));
        let key = |n: &str| NamespacedName { namespace: "portus".into(), name: n.into() };
        let issuer = "https://login.example.com";
        let aged = |t: i64| IdentityProviderState { creation_timestamp: at(t), ..state(issuer, vec![generate_key(1, 1).unwrap()]) };
        let held = |store: &ConfigStore| (store.idp.issuers.get(issuer).map(|k| k.clone()), store.policies.issuer_keys.contains_key(&idp_key_set(issuer)));
        let store = ConfigStore::new();
        publish(&store, &key("old"), aged(1_000)).unwrap();
        assert_eq!(publish(&store, &key("new"), aged(2_000)), Err(key("old")), "checked at publish, not only before the API calls");
        assert_eq!(held(&store), (Some(key("old")), true));

        // Both passed the early check and the younger was stored first:
        // the older's publish displaces it, and its late forget drops nothing.
        let store = ConfigStore::new();
        publish(&store, &key("new"), aged(2_000)).unwrap();
        publish(&store, &key("old"), aged(1_000)).unwrap();
        assert!(!store.idp.providers.contains_key(&key("new")));
        assert!(!forget(&store, "portus", "new"));
        assert_eq!(held(&store), (Some(key("old")), true));

        // A stale entry naming the issuer it no longer serves, forgotten or moved to another issuer.
        store.idp.providers.insert(key("stale"), aged(3_000));
        assert!(forget(&store, "portus", "stale"));
        assert_eq!(held(&store), (Some(key("old")), true));
        store.idp.providers.insert(key("stale"), aged(3_000));
        publish(&store, &key("stale"), IdentityProviderState { creation_timestamp: at(3_000), ..state("https://other.example.com", Vec::new()) }).unwrap();
        assert_eq!(held(&store), (Some(key("old")), true));
    }

    /// The review of S-3 (round 2): an IdentityProvider's delete or issuer
    /// change re-runs those waiting for its issuer, not five minutes later.
    #[test]
    fn identity_providers_waiting_for_a_freed_issuer_are_re_run() {
        let idp = |name: &str, issuer: &str| {
            let mut i = IdentityProvider::new(name, IdentityProviderSpec { issuer: issuer.into(), ..spec() });
            i.metadata.namespace = Some("portus".into());
            i
        };
        let all = [idp("old", "https://login.example.com"), idp("late", "https://login.example.com/"), idp("bad", "not a url")];
        let names = |store: &ConfigStore| waiting_for_an_issuer(store, &all).iter().map(|i| i.metadata.name.clone().unwrap()).collect::<Vec<_>>();
        let store = ConfigStore::new();
        let old = NamespacedName { namespace: "portus".into(), name: "old".into() };
        publish(&store, &old, state("https://login.example.com", Vec::new())).unwrap();
        assert!(names(&store).is_empty(), "the issuer is served: nobody to re-run");
        publish(&store, &old, state("https://elsewhere.example.com", Vec::new())).unwrap();
        assert_eq!(names(&store), ["late"], "issuer changed: the one waiting for it re-runs");
        publish(&store, &old, state("https://login.example.com", Vec::new())).unwrap();
        assert!(forget(&store, "portus", "old"));
        assert_eq!(names(&store), ["old", "late"], "deleted (its reflector entry would be gone too)");
    }

    /// The review of S-3 (round 2): a Conflicted IdentityProvider's issuer
    /// route is deleted, so its host and path stop reaching portus-idp twice.
    #[tokio::test]
    async fn a_conflicted_identity_provider_deletes_its_issuer_route() {
        use kube::client::Body;
        let mut idp = IdentityProvider::new("late", spec());
        idp.metadata.namespace = Some("portus".into());
        idp.metadata.generation = Some(1);
        idp.metadata.creation_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::from_second(2_000).unwrap()));
        let echo = serde_json::to_vec(&idp).unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
        let seen = requests.clone();
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            seen.lock().unwrap().push((req.method().to_string(), req.uri().path().to_string()));
            let body = match *req.method() {
                http::Method::DELETE => br#"{"kind":"Status","apiVersion":"v1","status":"Success"}"#.to_vec(),
                _ => echo.clone(),
            };
            async move { Ok::<_, std::convert::Infallible>(http::Response::builder().status(200).header("content-type", "application/json").body(Body::from(body)).unwrap()) }
        });
        let store = Arc::new(ConfigStore::new());
        let old = NamespacedName { namespace: "portus".into(), name: "old".into() };
        let issuer = validate(&spec()).unwrap().issuer;
        publish(&store, &old, IdentityProviderState { creation_timestamp: Some(Time(k8s_openapi::jiff::Timestamp::from_second(1_000).unwrap())), ..state(&issuer, Vec::new()) }).unwrap();
        let ctx = Arc::new(ReconcileContext { store: store.clone(), client: kube::Client::new(svc, "default") });
        reconcile_identity_provider(Arc::new(idp), ctx).await.unwrap();
        let requests = requests.lock().unwrap();
        assert!(requests.contains(&("DELETE".into(), "/apis/gateway.networking.k8s.io/v1/namespaces/portus/httproutes/idp-late".into())), "{requests:?}");
        assert_eq!(store.idp.issuers.get(&issuer).map(|k| k.clone()), Some(old));
    }

    #[test]
    fn the_config_lists_serving_providers_with_their_clients_only() {
        let store = ConfigStore::new();
        let corp = NamespacedName { namespace: "portus".into(), name: "corp".into() };
        publish(&store, &corp, state("https://login.example.com", Vec::new())).unwrap();
        let mut down = state("https://other.example.com", Vec::new());
        down.provider = None;
        publish(&store, &NamespacedName { namespace: "portus".into(), name: "down".into() }, down).unwrap();
        let client = |id: &str, idp: &NamespacedName| crate::store::OidcClientState {
            identity_provider: idp.clone(),
            client: portus_types::idp::Client { client_id: id.into(), ..Default::default() },
        };
        store.idp.oidc_clients.insert(NamespacedName { namespace: "b".into(), name: "x".into() }, client("b.x", &corp));
        store.idp.oidc_clients.insert(NamespacedName { namespace: "a".into(), name: "y".into() }, client("a.y", &corp));
        store.idp.oidc_clients.insert(NamespacedName { namespace: "a".into(), name: "z".into() }, client("a.z", &NamespacedName { namespace: "portus".into(), name: "gone".into() }));
        let config = build_config(&store);
        assert_eq!(config.providers.len(), 1, "a provider that cannot serve is left out");
        assert_eq!(config.providers[0].clients.iter().map(|c| c.client_id.as_str()).collect::<Vec<_>>(), ["a.y", "b.x"]);
    }
}
