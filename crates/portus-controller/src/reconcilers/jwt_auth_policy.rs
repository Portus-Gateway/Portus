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
//! issuer, with any JWKS URI, fetches into its own set and cannot change
//! the keys this namespace's routes trust. An IdentityProvider's keys serve
//! only objects in its own namespace (and AIRoutes that name it by
//! `identityProviderRef`); elsewhere its issuer is fetched like any other.
//! Each namespace holds at most [`MAX_KEY_SETS_PER_NAMESPACE`] sets and the
//! controller [`MAX_KEY_SETS`], so one namespace cannot starve the rest; when
//! the store is full, a namespace below its fair share takes a set from the
//! namespace holding the most.
//!
//! A JWKS that cannot be fetched does not un-accept the policy: the route
//! stays protected and refuses every token until keys arrive (fail closed),
//! and `ResolvedRefs=False` says why, by class only (the detail is logged).
//! A failed fetch is retried after 10 s, doubling to five minutes. An invalid
//! spec stays attached with no issuers, so its routes refuse every token, and
//! reports `Accepted=False`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use super::policy_common::{find_winner_key, is_header_name, is_http_url, resolve_conflicts, shadowed_by, shadowed_condition, RESERVED_HEADERS};
use super::{ReconcileContext, ReconcileError};
use crate::policy_types::{JWTAuthPolicy, JWTAuthPolicySpec};
use crate::status;
use crate::store::{ConfigStore, IssuerKeysState, JwtAuthPolicyState, JwtProviderState, NamespacedName, PolicyTargetKey, RequestFilterState};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::api::Api;
use kube::runtime::controller::Action;
use portus_types::jwks::{FetchError, JwksClient};

/// How often each policy re-runs to pick up rotated keys.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(300);
/// A key set fetched more recently than this is not fetched again, however
/// many objects or reconciles name it.
const MIN_REFETCH: Duration = Duration::from_secs(60);
/// The first retry after a failed fetch; each failure in a row doubles it,
/// up to [`REFRESH_INTERVAL`].
const RETRY_FIRST: Duration = Duration::from_secs(10);
/// The most key sets the controller holds (each JWKS is at most 1 MiB).
/// When full, sets no object names any more are dropped first.
pub const MAX_KEY_SETS: usize = 256;
/// The most fetched key sets objects in one namespace may hold.
pub const MAX_KEY_SETS_PER_NAMESPACE: usize = 32;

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

/// Whether an IdentityProvider in `namespace` serves `issuer`: only then do
/// its keys serve objects in `namespace` that name the issuer.
fn served_here(store: &ConfigStore, namespace: &str, issuer: &str) -> bool {
    store.idp.idp_issuers.get(issuer).is_some_and(|k| k.namespace == namespace)
}

/// The key set an object in `namespace` naming `source` verifies tokens
/// with: the IdentityProvider's when one in the same namespace serves the
/// issuer, else the keys fetched for exactly this (namespace, issuer, JWKS
/// URI).
pub fn key_set(store: &ConfigStore, namespace: &str, (issuer, jwks_uri): KeySource) -> String {
    if served_here(store, namespace, issuer) {
        idp_key_set(issuer)
    } else {
        format!("{namespace} {issuer} {}", jwks_uri.unwrap_or_default())
    }
}

/// How long after a fetch the set is due again: a minute after a success,
/// 10 s after a first failure, doubling to five minutes.
fn retry_after(failures: u32) -> Duration {
    match failures {
        0 => MIN_REFETCH,
        n => RETRY_FIRST.saturating_mul(1 << (n - 1).min(16)).min(REFRESH_INTERVAL),
    }
}

/// When the object naming `sources` in `namespace` should run again: as
/// soon as a failed set is due, else at [`REFRESH_INTERVAL`].
pub fn next_refresh(store: &ConfigStore, namespace: &str, sources: &[KeySource<'_>]) -> Duration {
    sources
        .iter()
        .filter_map(|&source| {
            let k = store.policies.issuer_keys.get(&key_set(store, namespace, source))?;
            (k.failures > 0).then(|| retry_after(k.failures).saturating_sub(k.fetched_at.elapsed()).max(Duration::from_secs(1)))
        })
        .fold(REFRESH_INTERVAL, Duration::min)
}

/// Every fetched key set some object in the store names.
fn referenced_key_sets(store: &ConfigStore) -> HashSet<String> {
    let mut wanted = HashSet::new();
    for p in store.policies.jwt_auth_policies.iter() {
        wanted.extend(p.providers.iter().map(|j| key_set(store, &p.key().namespace, (&j.issuer, j.jwks_uri.as_deref()))));
    }
    for f in store.policies.request_filters.iter() {
        if let RequestFilterState::Jwt(providers) = f.value() {
            wanted.extend(providers.iter().map(|j| key_set(store, &f.key().namespace, (&j.issuer, j.jwks_uri.as_deref()))));
        }
    }
    for r in store.ai.ai_routes.iter() {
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
        if served_here(store, namespace, issuer) {
            continue;
        }
        let id = key_set(store, namespace, (issuer, jwks_uri));
        if store.policies.issuer_keys.get(&id).is_some_and(|k| k.fetched_at.elapsed() < retry_after(k.failures)) {
            continue;
        }
        let fetched = portus_types::jwks::fetch(client, issuer, jwks_uri).await;
        record_fetch(store, namespace, &id, issuer, fetched);
    }
}

/// Keep what a fetch found for key set `id`, named in `namespace`. An
/// IdentityProvider in `namespace` that took the issuer while the fetch was
/// in flight wins: nothing is stored.
fn record_fetch(store: &ConfigStore, namespace: &str, id: &str, issuer: &str, fetched: Result<String, FetchError>) {
    if served_here(store, namespace, issuer) {
        return;
    }
    let previous = store.policies.issuer_keys.get(id).map(|e| e.clone());
    if previous.is_none()
        && let Err(cap) = make_room(store, namespace)
    {
        log::warn!("key set {id:?}: {cap}; not stored, its tokens are refused");
        return;
    }
    let state = match fetched {
        Ok(json) => IssuerKeysState { issuer: issuer.to_string(), jwks_json: Some(json), error: None, fetched_at: Instant::now(), failures: 0 },
        Err(e) => {
            log::warn!("issuer {issuer} (key set {id:?}): {e}");
            IssuerKeysState {
                issuer: issuer.to_string(),
                jwks_json: previous.as_ref().and_then(|prev| prev.jwks_json.clone()),
                error: Some(format!("JWKS fetch failed ({})", e.class())),
                fetched_at: Instant::now(),
                failures: previous.as_ref().map_or(0, |prev| prev.failures).saturating_add(1),
            }
        }
    };
    let changed = previous.as_ref().map(|prev| &prev.jwks_json) != Some(&state.jwks_json);
    store.policies.issuer_keys.insert(id.to_string(), state);
    if changed {
        store.notify_change();
    }
}

/// Which cap stops `namespace` from holding one more key set, if one does.
fn cap_reached(store: &ConfigStore, namespace: &str) -> Option<String> {
    let mine = store.policies.issuer_keys.iter().filter(|e| e.key().strip_prefix(namespace).is_some_and(|rest| rest.starts_with(' '))).count();
    if mine >= MAX_KEY_SETS_PER_NAMESPACE {
        Some(format!("namespace {namespace} already holds {MAX_KEY_SETS_PER_NAMESPACE} key sets (the per-namespace cap)"))
    } else if store.policies.issuer_keys.len() >= MAX_KEY_SETS {
        Some(format!("the controller already holds {MAX_KEY_SETS} key sets (the global cap)"))
    } else {
        None
    }
}

/// Whether one more key set named in `namespace` fits, dropping fetched
/// sets no object names when a cap is reached; else the cap that stops it.
/// IdentityProviders' sets are never dropped here.
fn make_room(store: &ConfigStore, namespace: &str) -> Result<(), String> {
    if cap_reached(store, namespace).is_none() {
        return Ok(());
    }
    let wanted = referenced_key_sets(store);
    store.policies.issuer_keys.retain(|id, _| id.starts_with("IdentityProvider ") || wanted.contains(id));
    if store.policies.issuer_keys.len() >= MAX_KEY_SETS {
        evict_for_fair_share(store, namespace);
    }
    cap_reached(store, namespace).map_or(Ok(()), Err)
}

/// The store is full of sets objects name. A namespace holding fewer than
/// its fair share (the cap over the namespaces holding sets, itself
/// included) takes the stalest set of the namespace holding the most.
fn evict_for_fair_share(store: &ConfigStore, namespace: &str) {
    let fetched_in = |id: &str| id.split_once(' ').map(|(ns, _)| ns.to_string()).filter(|_| !id.starts_with("IdentityProvider "));
    let mut held: HashMap<String, usize> = HashMap::new();
    for e in store.policies.issuer_keys.iter() {
        if let Some(ns) = fetched_in(e.key()) {
            *held.entry(ns).or_default() += 1;
        }
    }
    let mine = held.get(namespace).copied().unwrap_or(0);
    let namespaces = held.len() + usize::from(mine == 0);
    if mine >= MAX_KEY_SETS / namespaces {
        return;
    }
    let Some(most) = held.iter().max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0))).map(|(ns, _)| ns.clone()) else { return };
    let stalest = store.policies.issuer_keys.iter().filter(|e| fetched_in(e.key()).as_ref() == Some(&most)).min_by_key(|e| e.fetched_at).map(|e| e.key().clone());
    if let Some(id) = stalest {
        log::warn!("key store full: dropping key set {id:?} of namespace {most} (holding the most) for namespace {namespace}; its tokens are refused until it fits again");
        store.policies.issuer_keys.remove(&id);
        store.notify_change();
    }
}

/// `ResolvedRefs`: whether every source an object in `namespace` names has keys.
pub(crate) fn keys_condition(store: &ConfigStore, namespace: &str, sources: &[KeySource<'_>], generation: i64) -> Condition {
    let mut missing = Vec::new();
    let mut stale = Vec::new();
    for &(issuer, jwks_uri) in sources {
        match store.policies.issuer_keys.get(&key_set(store, namespace, (issuer, jwks_uri))) {
            Some(k) if k.jwks_json.is_some() => {
                if let Some(e) = &k.error {
                    stale.push(format!("{issuer}: {e}"));
                }
            }
            Some(k) => missing.push(format!("{issuer}: {}", k.error.as_deref().unwrap_or("not fetched yet"))),
            None => missing.push(format!("{issuer}: {}", cap_reached(store, namespace).unwrap_or_else(|| "not fetched yet".to_string()))),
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

    // An invalid spec stays attached with no issuers, so its routes refuse
    // every token; only losing a conflict detaches a policy.
    let validated = validate(&policy.spec);
    store.policies.jwt_auth_policies.insert(
        my_key.clone(),
        JwtAuthPolicyState {
            target: target.clone(),
            providers: validated.clone().unwrap_or_default(),
            generation,
            creation_timestamp: policy.metadata.creation_timestamp.clone(),
            accepted: true,
        },
    );
    resolve_conflicts(&my_key, &target, &store.policies.jwt_auth_policies);
    let accepted = store.policies.jwt_auth_policies.get(&my_key).is_some_and(|s| s.accepted);
    store.notify_change();
    if !accepted {
        let winner = find_winner_key(&target, &my_key, &store.policies.jwt_auth_policies)
            .map(|k| format!("Older JWTAuthPolicy {k} takes precedence"))
            .unwrap_or_else(|| "Conflicted with another policy".to_string());
        return Ok(vec![status::build_condition("Accepted", false, "Conflicted", &winner, generation)]);
    }
    if let Some(winner) = shadowed_by(store, "JWTAuthPolicy", &target) {
        return Ok(vec![shadowed_condition(&winner, generation)]);
    }
    match validated {
        Ok(providers) => Ok(vec![
            status::build_condition("Accepted", true, "Accepted", "Policy accepted", generation),
            keys_condition(store, namespace, &sources(&providers), generation),
        ]),
        Err(message) => Ok(vec![status::build_condition(
            "Accepted",
            false,
            "Invalid",
            &format!("{message}; every request is refused (401) until the spec is fixed"),
            generation,
        )]),
    }
}

/// Main reconcile function for JWTAuthPolicy resources.
pub async fn reconcile_jwt_auth_policy(policy: Arc<JWTAuthPolicy>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    let mut requeue = REFRESH_INTERVAL;
    if let (Ok(providers), Some(namespace)) = (validate(&policy.spec), policy.metadata.namespace.as_deref()) {
        refresh_key_sets(&ctx.store, namespace, &sources(&providers)).await;
        requeue = next_refresh(&ctx.store, namespace, &sources(&providers));
    }
    let desired_conditions = super::policy_common::reconcile_publishing(
        &ctx.store,
        &ctx.store.policies.jwt_auth_policies,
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
    // the requeue refreshes the keys, sooner while a fetch is failing.
    Ok(Action::requeue(requeue))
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
    /// `http://iss-<port>.test.svc:<port>` (test builds resolve `*.test.svc`
    /// to loopback).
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

    fn client() -> JwksClient {
        JwksClient::new().unwrap()
    }

    /// A failed fetch: a URL outside the rules.
    async fn refused() -> FetchError {
        portus_types::jwks::fetch(&client(), "https://login.example.com", Some("http://keys.example.com/keys")).await.unwrap_err()
    }

    /// Pretend the last fetch of key set `id` was a minute ago.
    fn age(store: &ConfigStore, id: &str) {
        store.policies.issuer_keys.alter(id, |_, mut k| {
            k.fetched_at = Instant::now() - MIN_REFETCH;
            k
        });
    }

    fn target() -> PolicyTargetKey {
        PolicyTargetKey { group: "gateway.networking.k8s.io".into(), kind: "HTTPRoute".into(), namespace: "default".into(), name: "api".into(), section_name: None }
    }

    fn held(json: Option<&str>, error: Option<&str>) -> IssuerKeysState {
        IssuerKeysState { issuer: String::new(), jwks_json: json.map(str::to_string), error: error.map(str::to_string), fetched_at: Instant::now(), failures: 0 }
    }

    #[test]
    fn invalid_specs_are_not_accepted_and_say_why_but_stay_attached() {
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
            let stored = store.policies.jwt_auth_policies.iter().next().unwrap().clone();
            assert!(stored.accepted && stored.providers.is_empty(), "{why}: attached with no issuers");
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
        let state = store.policies.jwt_auth_policies.iter().next().unwrap().clone();
        assert_eq!(state.providers[0].issuer, "https://dex.example.com", "trailing slash dropped");
        assert_eq!(state.providers[0].claim_to_headers, vec![("sub".to_string(), "x-user".to_string())]);

        store.policies.issuer_keys.insert("default https://dex.example.com ".into(), held(Some(JWKS), Some("GET …: HTTP 503")));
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
        let client = client();
        let id = format!("default {base} ");

        refresh_with(&store, "default", &[(&base, None)], &client).await;
        let held = store.policies.issuer_keys.get(&id).unwrap().clone();
        assert_eq!(held.jwks_json.as_deref(), Some(JWKS), "no discovery document: <issuer>/keys");
        assert!(held.error.is_none());
        let after_first = hits.load(std::sync::atomic::Ordering::SeqCst);

        refresh_with(&store, "default", &[(&base, None)], &client).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), after_first, "fetched less than a minute ago");

        routes.lock().unwrap().clear();
        age(&store, &id);
        refresh_with(&store, "default", &[(&base, None)], &client).await;
        let held = store.policies.issuer_keys.get(&id).unwrap().clone();
        assert_eq!(held.jwks_json.as_deref(), Some(JWKS), "a failed refresh keeps the previous keys");
        assert_eq!((held.error.as_deref(), held.failures), (Some("JWKS fetch failed (HTTP 4xx)"), 1), "status shows the class, not the URL");

        // A new jwksUri is its own key set: when it fails it has no keys.
        let elsewhere = format!("{base}/elsewhere");
        refresh_with(&store, "default", &[(&base, Some(&elsewhere))], &client).await;
        assert!(store.policies.issuer_keys.get(&format!("default {base} {elsewhere}")).unwrap().jwks_json.is_none());
    }

    /// R-6: two namespaces naming one issuer with different JWKS URIs hold
    /// separate key sets, and the same issuer and URI in two namespaces is
    /// still two sets: one namespace's fetch never changes the other's keys.
    #[tokio::test]
    async fn each_namespace_holds_its_own_key_set_for_an_issuer() {
        const OTHER: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"evil","x":"x","y":"y"}]}"#;
        let (base, routes, _) = issuer(vec![("/a", 200, JWKS.to_string()), ("/b", 200, OTHER.to_string())]).await;
        let client = client();
        let store = ConfigStore::new();
        let (a_uri, b_uri) = (format!("{base}/a"), format!("{base}/b"));
        refresh_with(&store, "team-a", &[(&base, Some(&a_uri))], &client).await;
        refresh_with(&store, "team-b", &[(&base, Some(&b_uri))], &client).await;
        let a_set = key_set(&store, "team-a", (&base, Some(&a_uri)));
        assert_eq!(store.policies.issuer_keys.get(&a_set).unwrap().jwks_json.as_deref(), Some(JWKS), "B's jwksUri does not replace A's keys");
        assert_eq!(store.policies.issuer_keys.get(&key_set(&store, "team-b", (&base, Some(&b_uri)))).unwrap().jwks_json.as_deref(), Some(OTHER));

        // Same issuer and URI, another namespace: another set, fetched on its own.
        routes.lock().unwrap()[0].2 = OTHER.to_string();
        refresh_with(&store, "team-c", &[(&base, Some(&a_uri))], &client).await;
        assert_ne!(key_set(&store, "team-c", (&base, Some(&a_uri))), a_set);
        assert_eq!(store.policies.issuer_keys.get(&a_set).unwrap().jwks_json.as_deref(), Some(JWKS), "team-c's fetch leaves team-a's keys alone");
    }

    fn name(store: &ConfigStore, namespace: &str, policy: &str, issuer: &str) {
        let state = JwtAuthPolicyState { target: target(), providers: validate(&make_policy("p", vec![provider(issuer)]).spec).unwrap(), generation: 1, creation_timestamp: None, accepted: true };
        store.policies.jwt_auth_policies.insert(NamespacedName { namespace: namespace.into(), name: policy.into() }, state);
    }

    #[test]
    fn the_key_store_is_bounded_and_drops_sets_nobody_names_first() {
        let store = ConfigStore::new();
        for i in 0..MAX_KEY_SETS {
            store.policies.issuer_keys.insert(format!("old https://gone-{i}.example.com "), held(Some(JWKS), None));
        }
        name(&store, "default", "p", "https://dex.example.com");
        store.policies.issuer_keys.insert(idp_key_set("https://login.example.com"), held(Some(JWKS), None));
        record_fetch(&store, "default", "default https://dex.example.com ", "https://dex.example.com", Ok(JWKS.into()));
        assert_eq!(store.policies.issuer_keys.len(), 2, "unnamed sets dropped, the IdentityProvider's kept, the new one stored");
        assert!(store.policies.issuer_keys.contains_key("default https://dex.example.com "));

        // Full of sets objects name, spread so no namespace is at its own cap.
        for i in 0..MAX_KEY_SETS {
            let (namespace, issuer) = (format!("ns-{}", i % 16), format!("https://named-{i}.example.com"));
            name(&store, &namespace, &format!("p{i}"), &issuer);
            store.policies.issuer_keys.insert(format!("{namespace} {issuer} "), held(Some(JWKS), None));
        }
        name(&store, "ns-0", "late", "https://one-too-many.example.com");
        record_fetch(&store, "ns-0", "ns-0 https://one-too-many.example.com ", "https://one-too-many.example.com", Ok(JWKS.into()));
        assert!(!store.policies.issuer_keys.contains_key("ns-0 https://one-too-many.example.com "), "full of named sets, at its fair share: refused");
        assert!(store.policies.issuer_keys.len() <= MAX_KEY_SETS + 2);
        let missing = keys_condition(&store, "ns-0", &[("https://one-too-many.example.com", None)], 1);
        assert!(missing.message.contains("the global cap"), "{}", missing.message);
    }

    /// The review of S-3: one namespace at its own cap cannot take the
    /// slots other namespaces need, and its status says which cap it hit.
    #[test]
    fn one_namespace_cannot_starve_the_others() {
        let store = ConfigStore::new();
        for i in 0..MAX_KEY_SETS_PER_NAMESPACE {
            let issuer = format!("https://greedy-{i}.example.com");
            name(&store, "greedy", &format!("p{i}"), &issuer);
            record_fetch(&store, "greedy", &format!("greedy {issuer} "), &issuer, Ok(JWKS.into()));
        }
        name(&store, "greedy", "more", "https://more.example.com");
        record_fetch(&store, "greedy", "greedy https://more.example.com ", "https://more.example.com", Ok(JWKS.into()));
        assert!(!store.policies.issuer_keys.contains_key("greedy https://more.example.com "));
        let refused = keys_condition(&store, "greedy", &[("https://more.example.com", None)], 1);
        assert!(refused.message.contains("namespace greedy already holds 32 key sets (the per-namespace cap)"), "{}", refused.message);

        name(&store, "modest", "p", "https://dex.example.com");
        record_fetch(&store, "modest", "modest https://dex.example.com ", "https://dex.example.com", Ok(JWKS.into()));
        assert!(store.policies.issuer_keys.contains_key("modest https://dex.example.com "), "another namespace still gets its keys");
    }

    /// The review of S-3 (round 2): eight namespaces at their own cap fill
    /// the global one with named sets; a ninth still gets keys, taking the
    /// stalest set of the namespace holding the most, and that namespace
    /// cannot take it back while it holds more than its fair share.
    #[test]
    fn a_namespace_below_its_fair_share_gets_a_set_when_the_store_is_full() {
        let store = ConfigStore::new();
        for n in 0..MAX_KEY_SETS / MAX_KEY_SETS_PER_NAMESPACE {
            for i in 0..MAX_KEY_SETS_PER_NAMESPACE {
                let (namespace, issuer) = (format!("ns-{n}"), format!("https://named-{i}.example.com"));
                name(&store, &namespace, &format!("p{i}"), &issuer);
                store.policies.issuer_keys.insert(format!("{namespace} {issuer} "), held(Some(JWKS), None));
            }
        }
        let stalest = "ns-0 https://named-5.example.com ";
        store.policies.issuer_keys.get_mut(stalest).unwrap().fetched_at = Instant::now().checked_sub(Duration::from_secs(3_600)).unwrap();
        assert_eq!(store.policies.issuer_keys.len(), MAX_KEY_SETS);

        name(&store, "ninth", "p", "https://dex.example.com");
        record_fetch(&store, "ninth", "ninth https://dex.example.com ", "https://dex.example.com", Ok(JWKS.into()));
        assert!(store.policies.issuer_keys.contains_key("ninth https://dex.example.com "), "the ninth namespace gets its keys");
        assert!(!store.policies.issuer_keys.contains_key(stalest), "the stalest set of the namespace holding the most went");
        assert_eq!(store.policies.issuer_keys.len(), MAX_KEY_SETS);

        record_fetch(&store, "ns-0", stalest, "https://named-5.example.com", Ok(JWKS.into()));
        assert!(!store.policies.issuer_keys.contains_key(stalest), "31 is over 256 / 9: no taking it back");
        assert!(store.policies.issuer_keys.contains_key("ninth https://dex.example.com "));
    }

    /// R-6 (review): an IdentityProvider's keys serve only its own
    /// namespace. One in `portus` serving A's issuer changes nothing for A:
    /// A's set is still fetched from A's jwksUri.
    #[tokio::test]
    async fn an_identity_provider_serves_its_issuer_only_in_its_own_namespace() {
        const IDP: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"idp","x":"x","y":"y"}]}"#;
        let (base, _, hits) = issuer(vec![("/a", 200, JWKS.to_string())]).await;
        let a_uri = format!("{base}/a");
        let store = ConfigStore::new();
        store.idp.idp_issuers.insert(base.clone(), NamespacedName { namespace: "portus".into(), name: "corp".into() });
        store.policies.issuer_keys.insert(idp_key_set(&base), held(Some(IDP), None));

        refresh_with(&store, "team-a", &[(&base, Some(&a_uri))], &client()).await;
        let a_set = key_set(&store, "team-a", (&base, Some(&a_uri)));
        assert_eq!(a_set, format!("team-a {base} {a_uri}"), "not the IdentityProvider's set");
        assert_eq!(store.policies.issuer_keys.get(&a_set).unwrap().jwks_json.as_deref(), Some(JWKS), "A's own keys");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // In its own namespace the IdentityProvider's keys serve, unfetched.
        refresh_with(&store, "portus", &[(&base, None)], &client()).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(key_set(&store, "portus", (&base, None)), idp_key_set(&base));
    }

    #[tokio::test]
    async fn a_fetch_that_fails_after_an_identity_provider_took_the_issuer_keeps_its_keys() {
        // The policy saw no IdentityProvider and fetched; while the fetch was in
        // flight the IdentityProvider published its keys. The failed fetch
        // must not replace them with nothing (every token would be refused).
        let store = ConfigStore::new();
        let issuer = "https://login.example.com";
        store.idp.idp_issuers.insert(issuer.into(), NamespacedName { namespace: "portus".into(), name: "corp".into() });
        store.policies.issuer_keys.insert(idp_key_set(issuer), held(Some(JWKS), None));
        record_fetch(&store, "portus", "portus https://login.example.com ", issuer, Err(refused().await));
        let held = store.policies.issuer_keys.get(&idp_key_set(issuer)).unwrap().clone();
        assert_eq!((held.jwks_json.as_deref(), held.error), (Some(JWKS), None));
        assert_eq!(store.policies.issuer_keys.len(), 1);
    }

    /// The review of S-3: a failed fetch is retried after 10 s, doubling to
    /// five minutes; a success after a minute at the earliest.
    #[tokio::test]
    async fn a_failed_fetch_backs_off_from_ten_seconds_to_five_minutes() {
        let waits: Vec<u64> = (0..8).map(|n| retry_after(n).as_secs()).collect();
        assert_eq!(waits, vec![60, 10, 20, 40, 80, 160, 300, 300]);
        let store = ConfigStore::new();
        let id = "default https://dex.example.com ";
        let sources = [("https://dex.example.com", None)];
        assert_eq!(next_refresh(&store, "default", &sources), REFRESH_INTERVAL, "nothing failed: the regular refresh");
        record_fetch(&store, "default", id, "https://dex.example.com", Err(refused().await));
        assert!(next_refresh(&store, "default", &sources) <= Duration::from_secs(10), "first failure: again within 10 s");
        record_fetch(&store, "default", id, "https://dex.example.com", Err(refused().await));
        let k = store.policies.issuer_keys.get(id).unwrap().clone();
        assert_eq!((k.failures, k.error.as_deref()), (2, Some("JWKS fetch failed (refused: https only (http only to *.svc), no link-local or metadata address, at most 3 https redirects)")));
        assert!(next_refresh(&store, "default", &sources) > Duration::from_secs(10));
        record_fetch(&store, "default", id, "https://dex.example.com", Ok(JWKS.into()));
        assert_eq!(store.policies.issuer_keys.get(id).unwrap().failures, 0);
    }

    /// The review of S-3: `ResolvedRefs` names the failure's class, never the
    /// address, port or connect error, so status cannot probe internal ports.
    #[tokio::test]
    async fn status_names_the_failure_class_only() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let issuer = format!("http://iss-{closed}.test.svc:{closed}");
        let store = ConfigStore::new();
        refresh_with(&store, "default", &[(&issuer, None)], &client()).await;
        let c = keys_condition(&store, "default", &[(&issuer, None)], 1);
        assert_eq!(c.message, format!("No keys, tokens from these issuers are refused: {issuer}: JWKS fetch failed (unreachable)"));
    }

    #[tokio::test]
    async fn discovery_documents_name_the_jwks_uri() {
        let (keys_base, _, _) = issuer(vec![("/certs", 200, JWKS.to_string())]).await;
        let (base, _, _) = issuer(vec![("/.well-known/openid-configuration", 200, format!(r#"{{"jwks_uri":"{keys_base}/certs"}}"#))]).await;
        let store = ConfigStore::new();
        refresh_with(&store, "default", &[(&base, None)], &client()).await;
        assert_eq!(store.policies.issuer_keys.get(&format!("default {base} ")).unwrap().jwks_json.as_deref(), Some(JWKS));
    }
}
