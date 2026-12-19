//! JWTAuthPolicy reconciler, and the controller's one JWT key source.
//!
//! Validates the providers, fetches each one's JWKS into the store
//! (`ConfigStore::issuer_keys`; at most once a minute per key set, and again
//! on the five-minute requeue so key rotation reaches the data planes),
//! resolves conflicts (oldest-timestamp-wins) and writes status. The data
//! planes never call an issuer: the compiled config carries the keys.
//!
//! Keys are held per key set: (namespace of the object naming the issuer,
//! issuer, JWKS URI). An object in another namespace that names the same
//! issuer with another JWKS URI fetches into its own set and cannot change
//! the keys this namespace's routes trust. Issuers a Portus IdentityProvider
//! serves have one set, the IdentityProvider's, never fetched.
//!
//! A JWKS that cannot be fetched does not un-accept the policy: the route
//! stays protected and refuses every token until keys arrive (fail closed),
//! and `ResolvedRefs=False` says why.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use super::policy_common::{find_winner_key, is_header_name, is_http_url, resolve_conflicts, RESERVED_HEADERS};
use super::{ReconcileContext, ReconcileError};
use crate::policy_types::{JWTAuthPolicy, JWTAuthPolicySpec};
use crate::status;
use crate::store::{ConfigStore, IssuerKeysState, JwtAuthPolicyState, JwtProviderState, NamespacedName, PolicyTargetKey, RequestFilterState};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use portus_types::jwks::JwksClient;

/// How often each policy re-runs to pick up rotated keys.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(300);
/// A key set fetched more recently than this is not fetched again, however
/// many objects or reconciles name it.
const MIN_REFETCH: Duration = Duration::from_secs(60);
/// The most key sets the controller holds (each JWKS is at most 1 MiB).
/// When full, sets no object names any more are dropped first.
pub const MAX_KEY_SETS: usize = 256;

/// The providers as the store keeps them, or what is wrong with the spec.
pub fn validate(spec: &JWTAuthPolicySpec) -> Result<Vec<JwtProviderState>, String> {
    validate_jwt(&spec.jwt)
}

/// A `jwt` block (JWTAuthPolicy, RequestFilter) as the store keeps it.
pub fn validate_jwt(jwt: &crate::policy_types::JwtSpec) -> Result<Vec<JwtProviderState>, String> {
    if jwt.providers.is_empty() {
        return Err("jwt.providers must name at least one issuer".to_string());
    }
    jwt
        .providers
        .iter()
        .map(|p| {
            let issuer = p.issuer.trim_end_matches('/');
            if !is_http_url(issuer) {
                return Err(format!("issuer {:?} is not an http(s) URL", p.issuer));
            }
            if let Some(uri) = &p.jwks_uri
                && !is_http_url(uri)
            {
                return Err(format!("jwksUri {uri:?} of issuer {issuer} is not an http(s) URL"));
            }
            if p.audiences.is_empty() || p.audiences.iter().any(|a| a.trim().is_empty()) {
                return Err(format!("issuer {issuer}: audiences must list at least one non-empty audience (tokens without a matching aud are refused)"));
            }
            let mut claim_to_headers: Vec<(String, String)> = Vec::new();
            for c in &p.claim_to_headers {
                let header = c.header.to_ascii_lowercase();
                if c.claim.is_empty() {
                    return Err(format!("issuer {issuer}: claimToHeaders entry for header {:?} names no claim", c.header));
                }
                if !is_header_name(&header) {
                    return Err(format!("issuer {issuer}: {:?} is not a valid header name", c.header));
                }
                if RESERVED_HEADERS.contains(&header.as_str()) {
                    return Err(format!("issuer {issuer}: claims cannot be written to the {header} header"));
                }
                if claim_to_headers.iter().any(|(_, h)| *h == header) {
                    return Err(format!("issuer {issuer}: header {header} is set from two claims"));
                }
                claim_to_headers.push((c.claim.clone(), header));
            }
            Ok(JwtProviderState {
                issuer: issuer.to_string(),
                audiences: p.audiences.clone(),
                jwks_uri: p.jwks_uri.clone(),
                claim_to_headers,
            })
        })
        .collect()
}

/// Where one provider's keys come from: (issuer, JWKS URI or discovery).
pub type KeySource<'a> = (&'a str, Option<&'a str>);

/// The key sources of `providers`.
pub fn sources(providers: &[JwtProviderState]) -> Vec<KeySource<'_>> {
    providers.iter().map(|p| (p.issuer.as_str(), p.jwks_uri.as_deref())).collect()
}

/// The key set id of the IdentityProvider serving `issuer`. Upper case, so
/// it never starts like a namespace and never equals a fetched set's id.
pub fn idp_key_set(issuer: &str) -> String {
    format!("IdentityProvider {issuer}")
}

/// The key set an object in `namespace` naming `source` verifies tokens
/// with: the IdentityProvider's when Portus serves the issuer, else the keys
/// fetched for exactly this (namespace, issuer, JWKS URI).
pub fn key_set(store: &ConfigStore, namespace: &str, (issuer, jwks_uri): KeySource) -> String {
    if store.idp_issuers.contains_key(issuer) {
        idp_key_set(issuer)
    } else {
        format!("{namespace} {issuer} {}", jwks_uri.unwrap_or_default())
    }
}

/// Every fetched key set some object in the store names.
fn referenced_key_sets(store: &ConfigStore) -> HashSet<String> {
    let mut wanted = HashSet::new();
    for p in store.jwt_auth_policies.iter() {
        wanted.extend(p.providers.iter().map(|j| key_set(store, &p.key().namespace, (&j.issuer, j.jwks_uri.as_deref()))));
    }
    for f in store.request_filters.iter() {
        if let RequestFilterState::Jwt(providers) = f.value() {
            wanted.extend(providers.iter().map(|j| key_set(store, &f.key().namespace, (&j.issuer, j.jwks_uri.as_deref()))));
        }
    }
    for r in store.ai_routes.iter() {
        if let Some(j) = r.jwt.as_ref().filter(|j| !j.issuer.is_empty()) {
            wanted.insert(key_set(store, &r.key().namespace, (&j.issuer, None)));
        }
    }
    wanted
}

fn jwks_client() -> &'static Result<JwksClient, String> {
    static CLIENT: OnceLock<Result<JwksClient, String>> = OnceLock::new();
    CLIENT.get_or_init(JwksClient::new)
}

/// Fetch the keys of every source an object in `namespace` names that has
/// not been fetched in the last minute. A changed key set triggers a
/// compile; a failed fetch keeps the keys already held.
pub async fn refresh_key_sets(store: &ConfigStore, namespace: &str, sources: &[KeySource<'_>]) {
    match jwks_client() {
        Ok(client) => refresh_with(store, namespace, sources, client).await,
        Err(e) => log::error!("no JWKS client, keys are not fetched and their tokens are refused: {e}"),
    }
}

async fn refresh_with(store: &ConfigStore, namespace: &str, sources: &[KeySource<'_>], client: &JwksClient) {
    for &(issuer, jwks_uri) in sources {
        if store.idp_issuers.contains_key(issuer) {
            continue;
        }
        let id = key_set(store, namespace, (issuer, jwks_uri));
        if store.issuer_keys.get(&id).is_some_and(|k| k.fetched_at.elapsed() < MIN_REFETCH) {
            continue;
        }
        let fetched = portus_types::jwks::fetch(client, issuer, jwks_uri).await;
        record_fetch(store, &id, issuer, jwks_uri, fetched);
    }
}

/// Keep what a fetch found for key set `id`. An IdentityProvider that took
/// the issuer while the fetch was in flight wins: nothing is stored.
fn record_fetch(store: &ConfigStore, id: &str, issuer: &str, jwks_uri: Option<&str>, fetched: Result<String, String>) {
    if store.idp_issuers.contains_key(issuer) {
        return;
    }
    let previous = store.issuer_keys.get(id).map(|e| e.clone());
    if previous.is_none() && !make_room(store) {
        log::warn!("key set {id:?}: the controller already holds {MAX_KEY_SETS} key sets that objects name; not stored, its tokens are refused");
        return;
    }
    let state = match fetched {
        Ok(json) => IssuerKeysState { issuer: issuer.to_string(), jwks_json: Some(json), error: None, fetched_at: Instant::now() },
        Err(e) => {
            log::warn!("issuer {issuer} (key set {id:?}, jwksUri {jwks_uri:?}): {e}");
            IssuerKeysState { issuer: issuer.to_string(), jwks_json: previous.as_ref().and_then(|prev| prev.jwks_json.clone()), error: Some(e), fetched_at: Instant::now() }
        }
    };
    let changed = previous.as_ref().map(|prev| &prev.jwks_json) != Some(&state.jwks_json);
    store.issuer_keys.insert(id.to_string(), state);
    if changed {
        store.notify_change();
    }
}

/// Whether one more key set fits, dropping fetched sets no object names
/// when the store is full. IdentityProviders' sets are never dropped here.
fn make_room(store: &ConfigStore) -> bool {
    if store.issuer_keys.len() < MAX_KEY_SETS {
        return true;
    }
    let wanted = referenced_key_sets(store);
    store.issuer_keys.retain(|id, _| id.starts_with("IdentityProvider ") || wanted.contains(id));
    store.issuer_keys.len() < MAX_KEY_SETS
}

/// `ResolvedRefs`: whether every source an object in `namespace` names has keys.
pub(crate) fn keys_condition(store: &ConfigStore, namespace: &str, sources: &[KeySource<'_>], generation: i64) -> Condition {
    let mut missing = Vec::new();
    let mut stale = Vec::new();
    for &(issuer, jwks_uri) in sources {
        match store.issuer_keys.get(&key_set(store, namespace, (issuer, jwks_uri))) {
            Some(k) if k.jwks_json.is_some() => {
                if let Some(e) = &k.error {
                    stale.push(format!("{issuer}: {e}"));
                }
            }
            Some(k) => missing.push(format!("{issuer}: {}", k.error.as_deref().unwrap_or("not fetched yet"))),
            None => missing.push(format!("{issuer}: not fetched yet")),
        }
    }
    if !missing.is_empty() {
        let message = format!("No keys, tokens from these issuers are refused: {}", missing.join("; "));
        return status::build_condition("ResolvedRefs", false, "JWKSUnavailable", &message, generation);
    }
    let message = if stale.is_empty() {
        "Keys fetched for every issuer".to_string()
    } else {
        format!("Using previously fetched keys, the last refresh failed: {}", stale.join("; "))
    };
    status::build_condition("ResolvedRefs", true, "ResolvedRefs", &message, generation)
}

/// Core reconciliation logic (store manipulation only; keys are fetched
/// beforehand by [`refresh_issuer_keys`]).
pub fn reconcile_inner(policy: &JWTAuthPolicy, store: &ConfigStore) -> Result<Vec<Condition>, ReconcileError> {
    let name = policy.metadata.name.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.name".to_string()))?;
    let namespace =
        policy.metadata.namespace.as_deref().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".to_string()))?;
    let generation = policy.metadata.generation.unwrap_or(0);
    let target_ref = &policy.spec.target_ref;
    let target = PolicyTargetKey {
        group: target_ref.group.clone(),
        kind: target_ref.kind.clone(),
        namespace: namespace.to_string(),
        name: target_ref.name.clone(),
        section_name: target_ref.section_name.clone(),
    };
    let my_key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };

    let providers = match validate(&policy.spec) {
        Ok(p) => p,
        Err(message) => {
            store.jwt_auth_policies.insert(
                my_key,
                JwtAuthPolicyState {
                    target,
                    providers: Vec::new(),
                    generation,
                    creation_timestamp: policy.metadata.creation_timestamp.clone(),
                    accepted: false,
                },
            );
            store.notify_change();
            return Ok(vec![
                status::build_condition("Accepted", false, "Invalid", &message, generation),
            ]);
        }
    };

    store.jwt_auth_policies.insert(
        my_key.clone(),
        JwtAuthPolicyState {
            target: target.clone(),
            providers: providers.clone(),
            generation,
            creation_timestamp: policy.metadata.creation_timestamp.clone(),
            accepted: true,
        },
    );
    resolve_conflicts(&my_key, &target, &store.jwt_auth_policies);
    let accepted = store.jwt_auth_policies.get(&my_key).is_some_and(|s| s.accepted);
    let accepted_condition = if accepted {
        status::build_condition("Accepted", true, "Accepted", "Policy accepted", generation)
    } else {
        let winner = find_winner_key(&target, &my_key, &store.jwt_auth_policies)
            .map(|k| format!("Older JWTAuthPolicy {k} takes precedence"))
            .unwrap_or_else(|| "Conflicted with another policy".to_string());
        status::build_condition("Accepted", false, "Conflicted", &winner, generation)
    };
    store.notify_change();
    Ok(vec![accepted_condition, keys_condition(store, namespace, &sources(&providers), generation)])
}

/// Main reconcile function for JWTAuthPolicy resources.
pub async fn reconcile_jwt_auth_policy(policy: Arc<JWTAuthPolicy>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    if let (Ok(providers), Some(namespace)) = (validate(&policy.spec), policy.metadata.namespace.as_deref()) {
        refresh_key_sets(&ctx.store, namespace, &sources(&providers)).await;
    }
    let desired_conditions = super::policy_common::reconcile_publishing(
        &ctx.store,
        &ctx.store.jwt_auth_policies,
        "JWTAuthPolicy",
        &policy.metadata,
        || reconcile_inner(&policy, &ctx.store),
    )?;

    let name = policy.metadata.name.as_deref().unwrap_or_default();
    let namespace = policy.metadata.namespace.as_deref().unwrap_or_default();
    let api: Api<JWTAuthPolicy> = Api::namespaced(ctx.client.clone(), namespace);
    if let Err(e) = super::policy_status::write_single(&ctx.store, &api, policy.as_ref(), desired_conditions).await {
        log::warn!("failed to write JWTAuthPolicy status for {namespace}/{name}: {e}; retrying");
        return Err(e.into());
    }
    // Siblings and data plane acks re-run this policy through store events;
    // the requeue refreshes the keys.
    Ok(Action::requeue(REFRESH_INTERVAL))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_types::{ClaimToHeader, JwtProviderSpec, JwtSpec, PolicyTargetRef};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const JWKS: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"x","y":"y"}]}"#;

    fn provider(issuer: &str) -> JwtProviderSpec {
        JwtProviderSpec { issuer: issuer.to_string(), audiences: vec!["api".to_string()], ..Default::default() }
    }

    fn make_policy(name: &str, providers: Vec<JwtProviderSpec>) -> JWTAuthPolicy {
        JWTAuthPolicy {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: JWTAuthPolicySpec {
                target_ref: PolicyTargetRef {
                    group: "gateway.networking.k8s.io".to_string(),
                    kind: "HTTPRoute".to_string(),
                    name: "api".to_string(),
                    section_name: None,
                },
                jwt: JwtSpec { providers },
            },
            status: None,
        }
    }

    fn condition<'a>(conditions: &'a [Condition], type_: &str) -> &'a Condition {
        conditions.iter().find(|c| c.type_ == type_).expect(type_)
    }

    type Routes = Arc<std::sync::Mutex<Vec<(&'static str, u16, String)>>>;

    /// A minimal issuer: answers `path → (status, body)` from `routes`
    /// (which a test may change) and counts requests. It is reached as
    /// `http://iss-<port>.test.svc:<port>` through [`client_for`].
    async fn issuer(routes: Vec<(&'static str, u16, String)>) -> (String, Routes, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://iss-{port}.test.svc:{port}");
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let routes: Routes = Arc::new(std::sync::Mutex::new(routes));
        let (counter, table) = (Arc::clone(&hits), Arc::clone(&routes));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let table = Arc::clone(&table);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (status, body) = table
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|(p, _, _)| *p == path)
                        .map(|(_, s, b)| (*s, b.clone()))
                        .unwrap_or((404, String::new()));
                    let resp = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (base, routes, hits)
    }

    /// A JWKS client that reaches the [`issuer`]s at `bases` on loopback.
    fn client_for(bases: &[&str]) -> JwksClient {
        let names: Vec<(String, std::net::SocketAddr)> = bases
            .iter()
            .map(|b| {
                let host = b.trim_start_matches("http://").split(':').next().unwrap().to_string();
                let port: u16 = b.rsplit(':').next().unwrap().parse().unwrap();
                (host, std::net::SocketAddr::from(([127, 0, 0, 1], port)))
            })
            .collect();
        JwksClient::resolving(&names.iter().map(|(h, a)| (h.as_str(), *a)).collect::<Vec<_>>()).unwrap()
    }

    /// Pretend the last fetch of key set `id` was a minute ago.
    fn age(store: &ConfigStore, id: &str) {
        store.issuer_keys.alter(id, |_, mut k| {
            k.fetched_at = Instant::now() - MIN_REFETCH;
            k
        });
    }

    fn target() -> PolicyTargetKey {
        PolicyTargetKey { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), namespace: "default".into(), name: "api".into(), section_name: None }
    }

    fn held(json: Option<&str>, error: Option<&str>) -> IssuerKeysState {
        IssuerKeysState { issuer: String::new(), jwks_json: json.map(str::to_string), error: error.map(str::to_string), fetched_at: Instant::now() }
    }

    #[test]
    fn invalid_specs_are_not_accepted_and_say_why() {
        let cases: Vec<(Vec<JwtProviderSpec>, &str)> = vec![
            (vec![], "at least one issuer"),
            (vec![JwtProviderSpec { audiences: vec![], ..provider("https://dex.example.com") }], "audiences must list"),
            (vec![JwtProviderSpec { audiences: vec![" ".into()], ..provider("https://dex.example.com") }], "audiences must list"),
            (vec![provider("dex.example.com")], "not an http(s) URL"),
            (vec![JwtProviderSpec { jwks_uri: Some("file:///keys".into()), ..provider("https://dex.example.com") }], "jwksUri"),
            (vec![JwtProviderSpec { claim_to_headers: vec![ClaimToHeader { claim: "sub".into(), header: "x user".into() }], ..provider("https://dex.example.com") }], "not a valid header name"),
            (vec![JwtProviderSpec { claim_to_headers: vec![ClaimToHeader { claim: "sub".into(), header: "Authorization".into() }], ..provider("https://dex.example.com") }], "authorization"),
            (vec![JwtProviderSpec { claim_to_headers: vec![ClaimToHeader { claim: "".into(), header: "x-user".into() }], ..provider("https://dex.example.com") }], "names no claim"),
            (
                vec![JwtProviderSpec {
                    claim_to_headers: vec![ClaimToHeader { claim: "sub".into(), header: "x-user".into() }, ClaimToHeader { claim: "email".into(), header: "X-User".into() }],
                    ..provider("https://dex.example.com")
                }],
                "two claims",
            ),
        ];
        for (providers, why) in cases {
            let store = ConfigStore::new();
            let conditions = reconcile_inner(&make_policy("p", providers), &store).unwrap();
            let accepted = condition(&conditions, "Accepted");
            assert_eq!((accepted.status.as_str(), accepted.reason.as_str()), ("False", "Invalid"), "{why}");
            assert!(accepted.message.contains(why), "{} should mention {why}", accepted.message);
            assert!(!store.jwt_auth_policies.iter().next().unwrap().accepted);
        }
    }

    #[test]
    fn a_valid_policy_is_accepted_and_reports_missing_keys() {
        let store = ConfigStore::new();
        let spec = JwtProviderSpec {
            issuer: "https://dex.example.com/".into(),
            audiences: vec!["api".into()],
            claim_to_headers: vec![ClaimToHeader { claim: "sub".into(), header: "X-User".into() }],
            ..Default::default()
        };
        let conditions = reconcile_inner(&make_policy("p", vec![spec]), &store).unwrap();
        assert_eq!(condition(&conditions, "Accepted").status, "True");
        let keys = condition(&conditions, "ResolvedRefs");
        assert_eq!((keys.status.as_str(), keys.reason.as_str()), ("False", "JWKSUnavailable"));
        let state = store.jwt_auth_policies.iter().next().unwrap().clone();
        assert_eq!(state.providers[0].issuer, "https://dex.example.com", "trailing slash dropped");
        assert_eq!(state.providers[0].claim_to_headers, vec![("sub".to_string(), "x-user".to_string())]);

        store.issuer_keys.insert("default https://dex.example.com ".into(), held(Some(JWKS), Some("GET …: HTTP 503")));
        let conditions = reconcile_inner(&make_policy("p", vec![provider("https://dex.example.com")]), &store).unwrap();
        let keys = condition(&conditions, "ResolvedRefs");
        assert_eq!(keys.status, "True");
        assert!(keys.message.contains("previously fetched"), "{}", keys.message);
    }

    #[test]
    fn the_oldest_policy_on_a_target_wins() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
        let store = ConfigStore::new();
        let mut older = make_policy("older", vec![provider("https://a.example.com")]);
        older.metadata.creation_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::from_second(1_000).unwrap()));
        let mut newer = make_policy("newer", vec![provider("https://b.example.com")]);
        newer.metadata.creation_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::from_second(2_000).unwrap()));
        reconcile_inner(&older, &store).unwrap();
        let conditions = reconcile_inner(&newer, &store).unwrap();
        let accepted = condition(&conditions, "Accepted");
        assert_eq!((accepted.status.as_str(), accepted.reason.as_str()), ("False", "Conflicted"));
        assert!(accepted.message.contains("default/older"), "{}", accepted.message);
    }

    #[tokio::test]
    async fn keys_are_fetched_once_a_minute_and_kept_when_the_issuer_fails() {
        let (base, routes, hits) = issuer(vec![("/keys", 200, JWKS.to_string())]).await;
        let store = ConfigStore::new();
        let client = client_for(&[&base]);
        let id = format!("default {base} ");

        refresh_with(&store, "default", &[(&base, None)], &client).await;
        let held = store.issuer_keys.get(&id).unwrap().clone();
        assert_eq!(held.jwks_json.as_deref(), Some(JWKS), "no discovery document: <issuer>/keys");
        assert!(held.error.is_none());
        let after_first = hits.load(std::sync::atomic::Ordering::SeqCst);

        refresh_with(&store, "default", &[(&base, None)], &client).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), after_first, "fetched less than a minute ago");

        routes.lock().unwrap().clear();
        age(&store, &id);
        refresh_with(&store, "default", &[(&base, None)], &client).await;
        let held = store.issuer_keys.get(&id).unwrap().clone();
        assert_eq!(held.jwks_json.as_deref(), Some(JWKS), "a failed refresh keeps the previous keys");
        assert!(held.error.as_deref().is_some_and(|e| e.contains("404")), "{:?}", held.error);

        // A new jwksUri is its own key set: when it fails it has no keys.
        let elsewhere = format!("{base}/elsewhere");
        refresh_with(&store, "default", &[(&base, Some(&elsewhere))], &client).await;
        assert!(store.issuer_keys.get(&format!("default {base} {elsewhere}")).unwrap().jwks_json.is_none());
    }

    /// R-6: two namespaces naming one issuer with different JWKS URIs hold
    /// separate key sets, and the same issuer and URI in two namespaces is
    /// still two sets: one namespace's fetch never changes the other's keys.
    #[tokio::test]
    async fn each_namespace_holds_its_own_key_set_for_an_issuer() {
        const OTHER: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"evil","x":"x","y":"y"}]}"#;
        let (base, routes, _) = issuer(vec![("/a", 200, JWKS.to_string()), ("/b", 200, OTHER.to_string())]).await;
        let client = client_for(&[&base]);
        let store = ConfigStore::new();
        let (a_uri, b_uri) = (format!("{base}/a"), format!("{base}/b"));
        refresh_with(&store, "team-a", &[(&base, Some(&a_uri))], &client).await;
        refresh_with(&store, "team-b", &[(&base, Some(&b_uri))], &client).await;
        let a_set = key_set(&store, "team-a", (&base, Some(&a_uri)));
        assert_eq!(store.issuer_keys.get(&a_set).unwrap().jwks_json.as_deref(), Some(JWKS), "B's jwksUri does not replace A's keys");
        assert_eq!(store.issuer_keys.get(&key_set(&store, "team-b", (&base, Some(&b_uri)))).unwrap().jwks_json.as_deref(), Some(OTHER));

        // Same issuer and URI, another namespace: another set, fetched on its own.
        routes.lock().unwrap()[0].2 = OTHER.to_string();
        refresh_with(&store, "team-c", &[(&base, Some(&a_uri))], &client).await;
        assert_ne!(key_set(&store, "team-c", (&base, Some(&a_uri))), a_set);
        assert_eq!(store.issuer_keys.get(&a_set).unwrap().jwks_json.as_deref(), Some(JWKS), "team-c's fetch leaves team-a's keys alone");
    }

    #[test]
    fn the_key_store_is_bounded_and_drops_sets_nobody_names_first() {
        let store = ConfigStore::new();
        for i in 0..MAX_KEY_SETS {
            store.issuer_keys.insert(format!("old https://gone-{i}.example.com "), held(Some(JWKS), None));
        }
        let named = JwtAuthPolicyState { target: target(), providers: validate(&make_policy("p", vec![provider("https://dex.example.com")]).spec).unwrap(), generation: 1, creation_timestamp: None, accepted: true };
        store.jwt_auth_policies.insert(NamespacedName { namespace: "default".into(), name: "p".into() }, named);
        store.issuer_keys.insert(idp_key_set("https://login.example.com"), held(Some(JWKS), None));
        record_fetch(&store, "default https://dex.example.com ", "https://dex.example.com", None, Ok(JWKS.into()));
        assert_eq!(store.issuer_keys.len(), 2, "unnamed sets dropped, the IdentityProvider's kept, the new one stored");
        assert!(store.issuer_keys.contains_key("default https://dex.example.com "));

        for i in 0..MAX_KEY_SETS {
            let issuer = format!("https://named-{i}.example.com");
            let state = JwtAuthPolicyState { target: target(), providers: validate(&make_policy("p", vec![provider(&issuer)]).spec).unwrap(), generation: 1, creation_timestamp: None, accepted: true };
            store.jwt_auth_policies.insert(NamespacedName { namespace: "default".into(), name: format!("p{i}") }, state);
            store.issuer_keys.insert(format!("default {issuer} "), held(Some(JWKS), None));
        }
        record_fetch(&store, "default https://one-too-many.example.com ", "https://one-too-many.example.com", None, Ok(JWKS.into()));
        assert!(!store.issuer_keys.contains_key("default https://one-too-many.example.com "), "full of named sets: refused");
        assert!(store.issuer_keys.len() <= MAX_KEY_SETS + 2);
    }

    #[tokio::test]
    async fn an_issuer_served_by_an_identity_provider_is_never_fetched() {
        let (base, _, hits) = issuer(vec![("/keys", 200, JWKS.to_string())]).await;
        let store = ConfigStore::new();
        store.idp_issuers.insert(base.clone(), crate::store::NamespacedName { namespace: "portus".into(), name: "corp".into() });
        refresh_with(&store, "default", &[(&base, None)], &client_for(&[&base])).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(store.issuer_keys.is_empty(), "the IdentityProvider supplies the keys");
        assert_eq!(key_set(&store, "default", (&base, None)), idp_key_set(&base));
    }

    #[test]
    fn a_fetch_that_fails_after_an_identity_provider_took_the_issuer_keeps_its_keys() {
        // The policy saw no IdentityProvider and fetched; while the fetch was in
        // flight the IdentityProvider published its keys. The failed fetch
        // must not replace them with nothing (every token would be refused).
        let store = ConfigStore::new();
        let issuer = "https://login.example.com";
        store.idp_issuers.insert(issuer.into(), crate::store::NamespacedName { namespace: "portus".into(), name: "corp".into() });
        store.issuer_keys.insert(idp_key_set(issuer), held(Some(JWKS), None));
        record_fetch(&store, "default https://login.example.com ", issuer, None, Err("GET https://login.example.com/keys: error sending request".into()));
        let held = store.issuer_keys.get(&idp_key_set(issuer)).unwrap().clone();
        assert_eq!((held.jwks_json.as_deref(), held.error), (Some(JWKS), None));
        assert_eq!(store.issuer_keys.len(), 1);
    }

    #[tokio::test]
    async fn discovery_documents_name_the_jwks_uri() {
        let (keys_base, _, _) = issuer(vec![("/certs", 200, JWKS.to_string())]).await;
        let (base, _, _) = issuer(vec![("/.well-known/openid-configuration", 200, format!(r#"{{"jwks_uri":"{keys_base}/certs"}}"#))]).await;
        let store = ConfigStore::new();
        refresh_with(&store, "default", &[(&base, None)], &client_for(&[&base, &keys_base])).await;
        assert_eq!(store.issuer_keys.get(&format!("default {base} ")).unwrap().jwks_json.as_deref(), Some(JWKS));
    }
}
