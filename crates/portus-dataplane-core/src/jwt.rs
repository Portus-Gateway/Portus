//! JSON Web Tokens: issuers' public keys, signature and claim verification,
//! and the JWTAuthPolicy check a route runs. The controller fetches every
//! JWKS and ships it in the config as key sets, one per (namespace of the
//! object that names it, issuer, JWKS URI), so no namespace can change the
//! keys another trusts; nothing here calls out. [`verify_claims`] is the one
//! verifier: JWTAuthPolicy, RequestFilter `jwt` (listener filters) and
//! AIRoute `auth.jwt` all go through it.

use std::sync::Arc;

use dashmap::DashMap;
use hashbrown::HashMap;
use http::{HeaderName, HeaderValue};
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use sha2::{Digest, Sha256};

/// Verified claims of one token.
pub type Claims = serde_json::Map<String, serde_json::Value>;

/// One issuer's public keys.
struct IssuerKeys {
    keys: Vec<(Option<String>, Algorithm, DecodingKey)>,
    /// Subjects refused before their tokens expire (disabled Agents).
    denied: Vec<Arc<str>>,
    /// Subjects whose tokens issued before a cut-off (unix seconds) are
    /// refused (Agents with a revoked workload certificate).
    cutoffs: Vec<(Arc<str>, u64)>,
    /// SHA-256 of the JWKS document the keys came from.
    fingerprint: [u8; 32],
}

impl IssuerKeys {
    /// Whether a token speaking for `chain`, issued at `iat`, is refused.
    fn refuses(&self, chain: &[Arc<str>], iat: u64) -> bool {
        chain.iter().any(|c| self.denied.contains(c) || self.cutoffs.iter().any(|(s, cut)| s == c && iat < *cut))
    }
}

/// Every key set, by the id the config gives it (`IssuerKeys.key_set`),
/// as the config carried them.
#[derive(Default)]
pub struct Jwks {
    issuers: HashMap<Arc<str>, IssuerKeys>,
}

impl Jwks {
    /// Build from `(key_set, jwks_json)` pairs; malformed keys are skipped.
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self::from_issuers(entries.into_iter().map(|(i, j)| (i, j, &[][..])))
    }

    /// As [`Self::from_entries`], with each issuer's denied subjects.
    pub fn from_issuers<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str, &'a [String])>) -> Self {
        Self::from_issuer_rules(entries.into_iter().map(|(i, j, d)| (i, j, d, &[][..])))
    }

    /// As [`Self::from_issuers`], with each issuer's subject cut-offs:
    /// `(subject, unix seconds)`, tokens issued before it refused.
    pub fn from_issuer_rules<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str, &'a [String], &'a [(String, u64)])>) -> Self {
        let mut issuers = HashMap::new();
        for (key_set, json, denied, cutoffs) in entries {
            let Ok(set) = serde_json::from_str::<JwkSet>(json) else {
                log::warn!("key set {key_set}: JWKS is not valid JSON, its tokens will be refused");
                continue;
            };
            let keys = set
                .keys
                .iter()
                .filter_map(|jwk| {
                    // A key published for encryption never verifies a signature.
                    if jwk.common.public_key_use.as_ref().is_some_and(|u| *u != jsonwebtoken::jwk::PublicKeyUse::Signature) {
                        return None;
                    }
                    let alg = match (&jwk.algorithm, jwk.common.key_algorithm) {
                        (_, Some(a)) => algorithm(a)?,
                        (AlgorithmParameters::RSA(_), None) => Algorithm::RS256,
                        (AlgorithmParameters::EllipticCurve(p), None) => match p.curve {
                            jsonwebtoken::jwk::EllipticCurve::P256 => Algorithm::ES256,
                            jsonwebtoken::jwk::EllipticCurve::P384 => Algorithm::ES384,
                            _ => return None,
                        },
                        (AlgorithmParameters::OctetKeyPair(_), None) => Algorithm::EdDSA,
                        // Symmetric or unknown keys never belong in a published JWKS.
                        (_, None) => return None,
                    };
                    let key = DecodingKey::from_jwk(jwk).ok()?;
                    Some((jwk.common.key_id.clone(), alg, key))
                })
                .collect();
            issuers.insert(
                Arc::from(key_set),
                IssuerKeys {
                    keys,
                    denied: denied.iter().map(|d| Arc::from(d.as_str())).collect(),
                    cutoffs: cutoffs.iter().map(|(s, c)| (Arc::from(s.as_str()), *c)).collect(),
                    fingerprint: Sha256::digest(json.as_bytes()).into(),
                },
            );
        }
        Self { issuers }
    }

    /// Whether `key_set` refuses a token speaking for `chain` (see
    /// [`acting_chain`]) issued at `iat`.
    pub fn denies(&self, key_set: &str, chain: &[Arc<str>], iat: u64) -> bool {
        self.issuers.get(key_set).is_some_and(|k| k.refuses(chain, iat))
    }

    /// SHA-256 of the JWKS document `key_set` came from; None without keys.
    pub fn fingerprint(&self, key_set: &str) -> Option<[u8; 32]> {
        self.issuers.get(key_set).map(|k| k.fingerprint)
    }
}

fn algorithm(a: jsonwebtoken::jwk::KeyAlgorithm) -> Option<Algorithm> {
    use jsonwebtoken::jwk::KeyAlgorithm as K;
    Some(match a {
        K::RS256 => Algorithm::RS256,
        K::RS384 => Algorithm::RS384,
        K::RS512 => Algorithm::RS512,
        K::PS256 => Algorithm::PS256,
        K::PS384 => Algorithm::PS384,
        K::PS512 => Algorithm::PS512,
        K::ES256 => Algorithm::ES256,
        K::ES384 => Algorithm::ES384,
        K::EdDSA => Algorithm::EdDSA,
        _ => return None,
    })
}

/// The claims and expiry of `token` when it is signed by one of the keys in
/// `key_set`, names `issuer`, is unexpired (and not before its `nbf`), has a
/// subject, and carries one of `audiences`. No audiences refuses every
/// token: an audience is required on every JWT surface.
pub fn verify_claims(token: &str, issuer: &str, key_set: &str, audiences: &[impl ToString], jwks: &Jwks, now_unix_secs: u64) -> Option<(Claims, u64)> {
    let header = jsonwebtoken::decode_header(token).ok()?;
    let keys = jwks.issuers.get(key_set)?;
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[issuer]);
    validation.validate_nbf = true;
    validation.set_audience(audiences);
    // jsonwebtoken checks `aud` only when the token carries one: without
    // this, a token with no `aud` would pass the audience requirement.
    validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
    let candidates = keys.keys.iter().filter(|(kid, alg, _)| {
        *alg == header.alg
            && match (&header.kid, kid) {
                (Some(h), Some(k)) => h == k,
                (Some(_), None) | (None, _) => true,
            }
    });
    let claims = candidates
        .filter_map(|(_, _, key)| jsonwebtoken::decode::<Claims>(token, key, &validation).ok())
        .map(|data| data.claims)
        .next()?;
    let exp = claims.get("exp")?.as_u64()?;
    if exp <= now_unix_secs {
        return None;
    }
    if keys.refuses(&acting_chain(&claims), issued_at(&claims)) {
        return None;
    }
    Some((claims, exp))
}

/// A token's `iat`; 0 (before any cut-off) when it has none.
pub fn issued_at(claims: &Claims) -> u64 {
    claims.get("iat").and_then(|v| v.as_u64()).unwrap_or(0)
}

/// Who a token speaks for: its `sub`, then each actor in its (nested)
/// RFC 8693 `act` claim, outermost first. At most 16 actors.
pub fn acting_chain(claims: &Claims) -> Vec<Arc<str>> {
    let mut chain: Vec<Arc<str>> = claims.get("sub").and_then(|s| s.as_str()).map(Arc::from).into_iter().collect();
    let mut act = claims.get("act");
    while let Some(a) = act.filter(|_| chain.len() < 17) {
        let Some(sub) = a.get("sub").and_then(|s| s.as_str()) else { break };
        chain.push(Arc::from(sub));
        act = a.get("act");
    }
    chain
}

/// The header the data plane sets on every proxied request to the client
/// certificate chain the TLS connection presented ([`client_cert_header`]),
/// after removing any value the client sent. The Portus IdentityProvider
/// binds agent tokens to it and checks SPIFFE workloads against it.
pub const CLIENT_CERT_HEADER: &str = "x-portus-client-cert";

/// The [`CLIENT_CERT_HEADER`] value for a chain (leaf first): each
/// certificate's DER in standard base64, comma-separated.
pub fn client_cert_header<'a>(chain: impl IntoIterator<Item = &'a [u8]>) -> String {
    use base64::Engine as _;
    chain.into_iter().map(|der| base64::engine::general_purpose::STANDARD.encode(der)).collect::<Vec<_>>().join(",")
}

/// RFC 8705's `x5t#S256` of a DER certificate: its SHA-256, base64url
/// without padding.
pub fn cert_thumbprint(der: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

/// What a token must be presented with (RFC 7800 `cnf`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Binding {
    /// No `cnf`: a bearer token.
    #[default]
    Bearer,
    /// RFC 8705: the connection must present the certificate with this
    /// thumbprint.
    Certificate(Arc<str>),
    /// A confirmation this data plane cannot check (DPoP's `jkt`, say):
    /// accepting it as a bearer token would defeat it, so it is refused.
    Unsupported,
}

impl Binding {
    pub fn of(claims: &Claims) -> Self {
        match claims.get("cnf") {
            None => Self::Bearer,
            Some(cnf) => match cnf.get("x5t#S256").and_then(|t| t.as_str()) {
                Some(t) if !t.is_empty() => Self::Certificate(Arc::from(t)),
                _ => Self::Unsupported,
            },
        }
    }

    /// Whether a request on a connection that presented `client_cert` (its
    /// thumbprint) may use the token.
    pub fn holds(&self, client_cert: Option<&str>) -> bool {
        match self {
            Self::Bearer => true,
            Self::Certificate(t) => client_cert == Some(t.as_ref()),
            Self::Unsupported => false,
        }
    }
}

/// The bearer token of an `Authorization` value (`Bearer` in any case).
pub fn bearer_token(authorization: &[u8]) -> Option<&str> {
    let value = std::str::from_utf8(authorization).ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// One issuer a JWTAuthPolicy trusts.
#[derive(Debug, Clone)]
pub struct Provider {
    pub issuer: Arc<str>,
    /// The key set (`IssuerKeys.key_set`) its tokens are verified with.
    pub key_set: Arc<str>,
    pub audiences: Vec<String>,
    /// Claims copied into request headers for the backend.
    pub claim_headers: Vec<(String, HeaderName)>,
}

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtRefusal {
    /// No bearer token.
    Missing,
    /// A token no provider accepts.
    Invalid,
}

/// Headers a verified token sets.
pub type ClaimHeaders = Arc<Vec<(HeaderName, HeaderValue)>>;

/// Verified tokens kept before the cache is cleared.
const TOKEN_CACHE_CAPACITY: usize = 10_000;

/// A route's JWTAuthPolicy: the providers, the headers it owns and the
/// tokens it has already verified.
pub struct JwtAuth {
    pub providers: Vec<Provider>,
    /// Every header any provider sets from a claim. They are removed from the
    /// client's request before the verified values are set, so a client can
    /// never supply them itself.
    pub owned_headers: Arc<Vec<HeaderName>>,
    /// Verified tokens by hash.
    cache: DashMap<[u8; 32], CachedToken>,
}

/// A verified token: the headers it sets, its expiry, its key set and who
/// it speaks for (so a subject denied since is refused on a hit too), and
/// what it must be presented with.
struct CachedToken {
    headers: ClaimHeaders,
    exp: u64,
    key_set: Arc<str>,
    chain: Vec<Arc<str>>,
    iat: u64,
    binding: Binding,
}

impl std::fmt::Debug for JwtAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtAuth").field("providers", &self.providers).field("cached_tokens", &self.cache.len()).finish()
    }
}

impl JwtAuth {
    pub fn new(providers: Vec<Provider>) -> Self {
        let mut owned: Vec<HeaderName> = Vec::new();
        for (_, h) in providers.iter().flat_map(|p| &p.claim_headers) {
            if !owned.contains(h) {
                owned.push(h.clone());
            }
        }
        Self { providers, owned_headers: Arc::new(owned), cache: DashMap::new() }
    }

    /// The headers to set for a request carrying `authorization` on a
    /// connection that presented `client_cert` (its thumbprint), or why it is
    /// refused. A token is verified once and then answered from the cache
    /// until it expires; its subjects and binding are checked every time.
    pub fn authenticate(
        &self,
        authorization: Option<&[u8]>,
        client_cert: Option<&str>,
        jwks: &Jwks,
        now_unix_secs: u64,
    ) -> Result<ClaimHeaders, JwtRefusal> {
        let token = authorization.and_then(bearer_token).ok_or(JwtRefusal::Missing)?;
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if let Some(hit) = self.cache.get(&hash) {
            if hit.exp > now_unix_secs {
                let usable = !jwks.denies(&hit.key_set, &hit.chain, hit.iat) && hit.binding.holds(client_cert);
                return if usable { Ok(Arc::clone(&hit.headers)) } else { Err(JwtRefusal::Invalid) };
            }
            drop(hit);
            self.cache.remove(&hash);
        }
        let (provider, claims, exp) = self
            .providers
            .iter()
            .find_map(|p| verify_claims(token, &p.issuer, &p.key_set, &p.audiences, jwks, now_unix_secs).map(|(c, exp)| (p, c, exp)))
            .ok_or(JwtRefusal::Invalid)?;
        let headers: ClaimHeaders = Arc::new(
            provider
                .claim_headers
                .iter()
                .filter_map(|(claim, header)| Some((header.clone(), claim_value(claims.get(claim)?)?)))
                .collect(),
        );
        let binding = Binding::of(&claims);
        let usable = binding.holds(client_cert);
        if self.cache.len() >= TOKEN_CACHE_CAPACITY {
            // Simple and rare: forget everything rather than track recency.
            self.cache.clear();
        }
        let cached = CachedToken {
            headers: Arc::clone(&headers),
            exp,
            key_set: Arc::clone(&provider.key_set),
            chain: acting_chain(&claims),
            iat: issued_at(&claims),
            binding,
        };
        self.cache.insert(hash, cached);
        if usable { Ok(headers) } else { Err(JwtRefusal::Invalid) }
    }
}

/// A claim as a header value: strings as they are, numbers and booleans as
/// JSON text, arrays of those comma-joined. Objects, nulls and values that
/// are not valid header text are left out.
fn claim_value(v: &serde_json::Value) -> Option<HeaderValue> {
    let scalar = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    };
    let text = match v {
        serde_json::Value::Array(items) => items.iter().map(scalar).collect::<Option<Vec<_>>>()?.join(","),
        other => scalar(other)?,
    };
    HeaderValue::from_str(&text).ok()
}

#[cfg(test)]
mod deny_tests {
    use super::tests::{issuer_keys, now, token};
    use super::*;

    #[test]
    fn a_denied_subject_is_refused_as_sub_or_anywhere_in_the_act_chain() {
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://login.example.com";
        let denied = vec!["agent:apps/rogue".to_string()];
        let set = Jwks::from_issuers([(iss, jwks.as_str(), denied.as_slice())]);
        let aud = ["api"];
        let ok = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "alice", "aud": "api", "exp": now() + 60, "act": { "sub": "agent:apps/good" } }));
        let (claims, _) = verify_claims(&ok, iss, iss, &aud, &set, now()).unwrap();
        assert_eq!(acting_chain(&claims).iter().map(|c| c.as_ref()).collect::<Vec<_>>(), ["alice", "agent:apps/good"]);
        let own = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "agent:apps/rogue", "aud": "api", "exp": now() + 60 }));
        assert!(verify_claims(&own, iss, iss, &aud, &set, now()).is_none());
        let nested = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "alice", "aud": "api", "exp": now() + 60, "act": { "sub": "agent:apps/good", "act": { "sub": "agent:apps/rogue" } } }));
        assert!(verify_claims(&nested, iss, iss, &aud, &set, now()).is_none());
        assert!(set.denies(iss, &[Arc::from("agent:apps/rogue")], now()));
        assert!(!set.denies("https://other", &[Arc::from("agent:apps/rogue")], now()));
    }

    #[test]
    fn an_agent_s_tokens_issued_before_its_cut_off_are_refused_even_when_cached() {
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://login.example.com";
        let none: &[String] = &[];
        let cut = now() - 10;
        let cutoffs = vec![("agent:apps/expert".to_string(), cut)];
        let open = Jwks::from_issuers([(iss, jwks.as_str(), none)]);
        let revoked = Jwks::from_issuer_rules([(iss, jwks.as_str(), none, cutoffs.as_slice())]);
        let auth = auth_for(iss);
        let old = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "agent:apps/expert", "iat": cut - 1, "aud": "api", "exp": now() + 60 }));
        let fresh = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "agent:apps/expert", "iat": cut, "aud": "api", "exp": now() + 60 }));
        let held = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "alice", "iat": cut - 1, "aud": "api", "exp": now() + 60, "act": { "sub": "agent:apps/expert" } }));
        let other = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "agent:apps/other", "iat": cut - 1, "aud": "api", "exp": now() + 60 }));
        assert!(auth.authenticate(Some(&bearer(&old)), None, &open, now()).is_ok(), "cached before the revocation");
        assert_eq!(auth.authenticate(Some(&bearer(&old)), None, &revoked, now()).unwrap_err(), JwtRefusal::Invalid, "the cache hit is refused");
        assert!(auth.authenticate(Some(&bearer(&fresh)), None, &revoked, now()).is_ok(), "issued at the cut-off: after the new certificate");
        assert!(auth.authenticate(Some(&bearer(&held)), None, &revoked, now()).is_err(), "a user's token the agent held from before");
        assert!(auth.authenticate(Some(&bearer(&other)), None, &revoked, now()).is_ok(), "another agent");
    }

    fn auth_for(iss: &str) -> JwtAuth {
        JwtAuth::new(vec![Provider { issuer: Arc::from(iss), key_set: Arc::from(iss), audiences: vec!["api".to_string()], claim_headers: Vec::new() }])
    }

    fn bearer(t: &str) -> Vec<u8> {
        format!("Bearer {t}").into_bytes()
    }

    #[test]
    fn a_route_policy_refuses_a_cached_token_once_its_agent_is_denied() {
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://login.example.com";
        let none: &[String] = &[];
        let denied = vec!["agent:apps/rogue".to_string()];
        let open = Jwks::from_issuers([(iss, jwks.as_str(), none)]);
        let closed = Jwks::from_issuers([(iss, jwks.as_str(), denied.as_slice())]);
        let auth = auth_for(iss);
        let t = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "agent:apps/rogue", "aud": "api", "exp": now() + 60 }));
        assert!(auth.authenticate(Some(&bearer(&t)), None, &open, now()).is_ok());
        assert_eq!(auth.authenticate(Some(&bearer(&t)), None, &closed, now()).unwrap_err(), JwtRefusal::Invalid, "the cache hit is refused");
        assert!(auth.authenticate(Some(&bearer(&t)), None, &open, now()).is_ok(), "re-enabled");
    }

    #[test]
    fn a_certificate_bound_token_needs_the_certificate_it_names() {
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://login.example.com";
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let mine = cert_thumbprint(b"agent certificate");
        let theirs = cert_thumbprint(b"another certificate");
        let t = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "agent:apps/helper", "aud": "api", "exp": now() + 60, "cnf": { "x5t#S256": mine } }));
        let auth = auth_for(iss);
        assert_eq!(auth.authenticate(Some(&bearer(&t)), None, &set, now()).unwrap_err(), JwtRefusal::Invalid, "no certificate");
        assert_eq!(auth.authenticate(Some(&bearer(&t)), Some(&theirs), &set, now()).unwrap_err(), JwtRefusal::Invalid, "the wrong certificate");
        assert!(auth.authenticate(Some(&bearer(&t)), Some(&mine), &set, now()).is_ok());
        assert_eq!(auth.authenticate(Some(&bearer(&t)), Some(&theirs), &set, now()).unwrap_err(), JwtRefusal::Invalid, "a cache hit checks it too");
        let fresh = auth_for(iss);
        assert!(fresh.authenticate(Some(&bearer(&t)), Some(&theirs), &set, now()).is_err());
        assert!(fresh.authenticate(Some(&bearer(&t)), Some(&mine), &set, now()).is_ok(), "a refused first use does not poison the cache");
        let plain = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "alice", "aud": "api", "exp": now() + 60 }));
        assert!(auth.authenticate(Some(&bearer(&plain)), Some(&mine), &set, now()).is_ok(), "a bearer token ignores the certificate");
        let dpop = token(&key, "k1", serde_json::json!({ "iss": iss, "sub": "alice", "aud": "api", "exp": now() + 60, "cnf": { "jkt": "abc" } }));
        assert_eq!(auth.authenticate(Some(&bearer(&dpop)), Some(&mine), &set, now()).unwrap_err(), JwtRefusal::Invalid, "a confirmation we cannot check");
    }

    #[test]
    fn the_client_certificate_header_is_the_chain_leaf_first() {
        assert_eq!(client_cert_header([b"leaf".as_slice(), b"ca".as_slice()]), "bGVhZg==,Y2E=");
    }

    #[test]
    fn thumbprints_are_unpadded_base64url_sha256() {
        // RFC 4648 test vector: SHA-256("abc").
        assert_eq!(cert_thumbprint(b"abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
        assert_eq!(Binding::of(&serde_json::Map::new()), Binding::Bearer);
        let claims = |v: serde_json::Value| v.as_object().cloned().unwrap_or_default();
        assert_eq!(Binding::of(&claims(serde_json::json!({ "cnf": { "x5t#S256": "" } }))), Binding::Unsupported);
        assert_eq!(Binding::of(&claims(serde_json::json!({ "cnf": { "x5t#S256": "t" } }))), Binding::Certificate(Arc::from("t")));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    pub(crate) fn now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    /// A P-256 key pair: the private key for signing tests, the public key
    /// as the issuer would publish it.
    pub(crate) fn issuer_keys(kid: &str) -> (EncodingKey, String) {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key");
        let raw = pair.public_key_raw(); // 0x04 || x || y
        assert_eq!(raw.len(), 65);
        let jwks = format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"{kid}","alg":"ES256","use":"sig","x":"{}","y":"{}"}}]}}"#,
            base64url(&raw[1..33]),
            base64url(&raw[33..65])
        );
        (EncodingKey::from_ec_der(&pair.serialize_der()), jwks)
    }

    fn base64url(b: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in b.chunks(3) {
            let n = chunk.iter().fold(0u32, |acc, x| (acc << 8) | u32::from(*x)) << (8 * (3 - chunk.len()));
            for i in 0..=chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out
    }

    pub(crate) fn token(key: &EncodingKey, kid: &str, claims: serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(kid.to_string());
        encode(&header, &claims, key).expect("sign")
    }

    const DEX: &str = "https://dex.example.com";
    const GOOGLE: &str = "https://accounts.example.org";

    fn provider(issuer: &str, audiences: &[&str], headers: &[(&str, &str)]) -> Provider {
        Provider {
            issuer: Arc::from(issuer),
            key_set: Arc::from(issuer),
            audiences: audiences.iter().map(|a| a.to_string()).collect(),
            claim_headers: headers.iter().map(|(c, h)| (c.to_string(), HeaderName::from_bytes(h.as_bytes()).unwrap())).collect(),
        }
    }

    fn bearer(t: &str) -> Vec<u8> {
        format!("Bearer {t}").into_bytes()
    }

    #[test]
    fn bearer_tokens_are_read_from_the_authorization_value() {
        assert_eq!(bearer_token(b"Bearer abc.def.ghi"), Some("abc.def.ghi"));
        assert_eq!(bearer_token(b"bearer  abc "), Some("abc"));
        assert_eq!(bearer_token(b"Basic dXNlcjpwdw=="), None);
        assert_eq!(bearer_token(b"Bearer "), None);
        assert_eq!(bearer_token(b"Bearer"), None);
        assert_eq!(bearer_token(&[0xff, b' ', b'x']), None);
    }

    #[test]
    fn a_valid_token_sets_its_claims_as_headers() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([(DEX, jwks.as_str())]);
        let auth = JwtAuth::new(vec![provider(DEX, &["api"], &[("sub", "x-user"), ("groups", "x-groups"), ("tier", "x-tier"), ("missing", "x-missing"), ("org", "x-org")])]);
        let t = token(&key, "k1", serde_json::json!({"iss":DEX,"sub":"alice","aud":"api","exp":now()+600,"groups":["eng","ops"],"tier":3,"org":{"id":1}}));
        let headers = auth.authenticate(Some(&bearer(&t)), None, &set, now()).expect("valid");
        let got: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (n.as_str(), v.to_str().unwrap())).collect();
        assert_eq!(got, vec![("x-user", "alice"), ("x-groups", "eng,ops"), ("x-tier", "3")], "objects and absent claims set nothing");
        assert_eq!(auth.owned_headers.len(), 5, "every configured header is stripped from the client request");
    }

    #[test]
    fn missing_malformed_or_untrusted_tokens_are_refused() {
        let (key, jwks) = issuer_keys("k1");
        let (stranger, _) = issuer_keys("k1");
        let set = Jwks::from_entries([(DEX, jwks.as_str())]);
        let auth = JwtAuth::new(vec![provider(DEX, &["api"], &[])]);
        let claims = |aud: &str, iss: &str, exp: u64| serde_json::json!({"iss":iss,"sub":"bob","aud":aud,"exp":exp});
        let check = |t: &str| auth.authenticate(Some(&bearer(t)), None, &set, now());
        assert_eq!(auth.authenticate(None, None, &set, now()).unwrap_err(), JwtRefusal::Missing);
        assert_eq!(auth.authenticate(Some(b"Basic dXNlcjpwdw=="), None, &set, now()).unwrap_err(), JwtRefusal::Missing);
        assert_eq!(check("not.a.jwt").unwrap_err(), JwtRefusal::Invalid);
        assert_eq!(check(&token(&key, "k1", claims("other", DEX, now() + 60))).unwrap_err(), JwtRefusal::Invalid, "audience");
        assert_eq!(check(&token(&key, "k1", claims("api", "https://evil.example.com", now() + 60))).unwrap_err(), JwtRefusal::Invalid, "issuer");
        assert_eq!(check(&token(&key, "k1", claims("api", DEX, now() - 120))).unwrap_err(), JwtRefusal::Invalid, "expired");
        assert_eq!(check(&token(&stranger, "k1", claims("api", DEX, now() + 60))).unwrap_err(), JwtRefusal::Invalid, "a key the issuer never published");
        let early = token(&key, "k1", serde_json::json!({"iss":DEX,"sub":"bob","aud":"api","exp":now()+600,"nbf":now()+300}));
        assert_eq!(check(&early).unwrap_err(), JwtRefusal::Invalid, "not yet valid");
        let no_sub = token(&key, "k1", serde_json::json!({"iss":DEX,"aud":"api","exp":now()+600}));
        assert_eq!(check(&no_sub).unwrap_err(), JwtRefusal::Invalid, "a subject is required");
        let mut crit = Header::new(Algorithm::ES256);
        crit.kid = Some("k1".to_string());
        crit.crit = Some(vec!["https://example.com/must-understand".to_string()]);
        let with_crit = encode(&crit, &claims("api", DEX, now() + 60), &key).expect("sign");
        assert_eq!(check(&with_crit).unwrap_err(), JwtRefusal::Invalid, "an unknown critical header extension");
        let no_aud = token(&key, "k1", serde_json::json!({"iss":DEX,"sub":"bob","exp":now()+600}));
        assert_eq!(check(&no_aud).unwrap_err(), JwtRefusal::Invalid, "a token without aud");
        let no_audiences = JwtAuth::new(vec![provider(DEX, &[], &[])]);
        let valid = token(&key, "k1", claims("api", DEX, now() + 60));
        assert_eq!(no_audiences.authenticate(Some(&bearer(&valid)), None, &set, now()).unwrap_err(), JwtRefusal::Invalid, "a provider naming no audience accepts nothing");
        assert!(check(&token(&key, "k1", claims("api", DEX, now() + 60))).is_ok());
        // A key published for encryption (`use: enc`) verifies nothing; no `use` is fine.
        for (published, ok) in [(jwks.replace(r#""use":"sig""#, r#""use":"enc""#), false), (jwks.replace(r#","use":"sig""#, ""), true)] {
            let set = Jwks::from_entries([(DEX, published.as_str())]);
            assert_eq!(auth.authenticate(Some(&bearer(&token(&key, "k1", claims("api", DEX, now() + 60)))), None, &set, now()).is_ok(), ok, "{published}");
        }
        // No keys for the issuer (the controller could not fetch them): closed.
        assert_eq!(auth.authenticate(Some(&bearer(&token(&key, "k1", claims("api", DEX, now() + 60)))), None, &Jwks::default(), now()).unwrap_err(), JwtRefusal::Invalid);
    }

    #[test]
    fn each_token_is_checked_against_the_provider_that_issued_it() {
        let (dex_key, dex_jwks) = issuer_keys("d1");
        let (org_key, org_jwks) = issuer_keys("g1");
        let set = Jwks::from_entries([(DEX, dex_jwks.as_str()), (GOOGLE, org_jwks.as_str())]);
        let auth = JwtAuth::new(vec![provider(DEX, &["api"], &[("email", "x-email")]), provider(GOOGLE, &["portus"], &[("sub", "x-user")])]);
        let from_org = token(&org_key, "g1", serde_json::json!({"iss":GOOGLE,"sub":"carol","aud":"portus","exp":now()+600,"email":"c@example.org"}));
        let headers = auth.authenticate(Some(&bearer(&from_org)), None, &set, now()).expect("second provider");
        assert_eq!(headers.as_slice(), &[(HeaderName::from_static("x-user"), HeaderValue::from_static("carol"))], "the matching provider's headers only");
        let from_dex = token(&dex_key, "d1", serde_json::json!({"iss":DEX,"sub":"dave","aud":"api","exp":now()+600,"email":"d@example.com"}));
        assert!(auth.authenticate(Some(&bearer(&from_dex)), None, &set, now()).is_ok(), "the first provider");
        // A token signed by dex's key but claiming the other issuer fails both.
        let forged = token(&dex_key, "g1", serde_json::json!({"iss":GOOGLE,"sub":"eve","aud":"portus","exp":now()+600}));
        assert_eq!(auth.authenticate(Some(&bearer(&forged)), None, &set, now()).unwrap_err(), JwtRefusal::Invalid);
    }

    /// R-6: two key sets for one issuer (two namespaces, or two JWKS URIs)
    /// never lend each other keys.
    #[test]
    fn a_token_verifies_only_with_the_key_set_its_provider_names() {
        let (a_key, a_jwks) = issuer_keys("k1");
        let (b_key, b_jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("team-a dex", a_jwks.as_str()), ("team-b dex", b_jwks.as_str())]);
        let for_set = |key_set: &str| JwtAuth::new(vec![Provider { key_set: Arc::from(key_set), ..provider(DEX, &["api"], &[]) }]);
        let claims = serde_json::json!({"iss":DEX,"sub":"mallory","aud":"api","exp":now()+600});
        let from_b = token(&b_key, "k1", claims.clone());
        assert_eq!(for_set("team-a dex").authenticate(Some(&bearer(&from_b)), None, &set, now()).unwrap_err(), JwtRefusal::Invalid, "B's key on A's route");
        assert!(for_set("team-b dex").authenticate(Some(&bearer(&from_b)), None, &set, now()).is_ok());
        let from_a = token(&a_key, "k1", claims);
        assert!(for_set("team-a dex").authenticate(Some(&bearer(&from_a)), None, &set, now()).is_ok());
        assert!(for_set(DEX).authenticate(Some(&bearer(&from_a)), None, &set, now()).is_err(), "the bare issuer names no key set");
    }

    #[test]
    fn verified_tokens_are_cached_until_they_expire() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([(DEX, jwks.as_str())]);
        let auth = JwtAuth::new(vec![provider(DEX, &["api"], &[("sub", "x-user")])]);
        let t = token(&key, "k1", serde_json::json!({"iss":DEX,"sub":"frank","aud":"api","exp":now()+3}));
        assert!(auth.authenticate(Some(&bearer(&t)), None, &set, now()).is_ok());
        assert!(auth.authenticate(Some(&bearer(&t)), None, &Jwks::default(), now()).is_ok(), "a hit needs no keys");
        assert_eq!(auth.authenticate(Some(&bearer(&t)), None, &set, now() + 4).unwrap_err(), JwtRefusal::Invalid, "past exp it is verified again and fails");
        assert_eq!(auth.cache.len(), 0);
    }
}
