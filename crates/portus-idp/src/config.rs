//! What portus-idp serves, built from the controller's [`IdpConfig`]: each
//! provider with its signing keys loaded and its JWKS ready to send.

use std::collections::HashMap;
use std::sync::Arc;

use aws_lc_rs::rsa::KeyPair;
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use portus_types::idp::{IdpConfig, Provider};

/// One provider, ready to serve.
pub struct ProviderRt {
    pub cfg: Provider,
    /// Host of the issuer, lowercase, without a port.
    pub host: String,
    /// Path prefix of the issuer, "" or "/x".
    pub path: String,
    /// kid -> key pair.
    pub keys: HashMap<String, Arc<KeyPair>>,
    /// kid -> verification key, for tokens this provider issued.
    pub verify: HashMap<String, jsonwebtoken::DecodingKey>,
    pub jwks_json: String,
    /// Distinguishes this provider's cookies from another's on the same host.
    pub cookie_tag: String,
}

pub struct Runtime {
    pub providers: Vec<Arc<ProviderRt>>,
}

impl Runtime {
    pub fn empty() -> Self {
        Self { providers: Vec::new() }
    }

    /// Build from the controller's document; a provider whose keys do not
    /// load is left out (and logged), never served half-configured.
    pub fn build(config: &IdpConfig) -> Self {
        let providers = config
            .providers
            .iter()
            .filter_map(|p| match ProviderRt::build(p) {
                Ok(rt) => Some(Arc::new(rt)),
                Err(e) => {
                    log::error!("IdentityProvider {}: {e}; not served", p.key);
                    None
                }
            })
            .collect();
        Self { providers }
    }

    /// The provider whose issuer this request is for, and the endpoint path
    /// after the issuer's own path. Longest issuer path wins.
    pub fn route(&self, host: &str, path: &str) -> Option<(Arc<ProviderRt>, String)> {
        let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h).to_ascii_lowercase();
        self.providers
            .iter()
            .filter(|p| p.host == host)
            .filter_map(|p| {
                let rest = path.strip_prefix(p.path.as_str())?;
                (rest.is_empty() || rest.starts_with('/')).then(|| (Arc::clone(p), rest.to_string()))
            })
            .max_by_key(|(p, _)| p.path.len())
    }
}

impl ProviderRt {
    pub fn build(cfg: &Provider) -> Result<Self, String> {
        let rest = cfg.issuer.strip_prefix("https://").or_else(|| cfg.issuer.strip_prefix("http://")).ok_or("issuer is not an http(s) URL")?;
        let (authority, path) = rest.split_once('/').map_or((rest, String::new()), |(h, p)| (h, format!("/{}", p.trim_end_matches('/'))));
        let path = if path == "/" { String::new() } else { path };
        let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h).to_ascii_lowercase();
        if cfg.keys.is_empty() {
            return Err("no signing keys".into());
        }
        let mut keys = HashMap::new();
        let mut verify = HashMap::new();
        let mut jwks = Vec::new();
        for k in &cfg.keys {
            let der = base64::engine::general_purpose::STANDARD.decode(&k.pkcs8_b64).map_err(|e| format!("key {}: {e}", k.kid))?;
            let pair = KeyPair::from_pkcs8(&der).map_err(|e| format!("key {}: {e}", k.kid))?;
            let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            let (n, e) = (b64(pair.public_key().modulus().big_endian_without_leading_zero()), b64(pair.public_key().exponent().big_endian_without_leading_zero()));
            verify.insert(k.kid.clone(), jsonwebtoken::DecodingKey::from_rsa_components(&n, &e).map_err(|e| format!("key {}: {e}", k.kid))?);
            jwks.push(serde_json::json!({ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": k.kid, "n": n, "e": e }));
            keys.insert(k.kid.clone(), Arc::new(pair));
        }
        let digest = <sha2::Sha256 as sha2::Digest>::digest(cfg.issuer.as_bytes());
        let cookie_tag = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self { cfg: cfg.clone(), host, path, keys, verify, jwks_json: serde_json::json!({ "keys": jwks }).to_string(), cookie_tag })
    }

    /// `<issuer><suffix>`.
    pub fn url(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.cfg.issuer)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use portus_types::idp::{Client, SigningKey, Upstream};

    /// A fresh RSA key as the controller would write it.
    pub fn signing_key(kid: &str) -> SigningKey {
        let pair = KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let der = aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&pair).unwrap();
        SigningKey { kid: kid.into(), pkcs8_b64: base64::engine::general_purpose::STANDARD.encode(der.as_ref()), created_unix: 0, sign_from_unix: 0 }
    }

    pub fn provider(issuer: &str, upstream: &str) -> Provider {
        Provider {
            key: "portus/corp".into(),
            issuer: issuer.into(),
            upstream: Upstream { issuer: upstream.into(), client_id: "up-client".into(), client_secret: "up-secret".into(), scopes: vec!["openid".into(), "email".into()] },
            groups_claim: "groups".into(),
            access_ttl_secs: 3600,
            id_ttl_secs: 3600,
            session_ttl_secs: 3600,
            keys: vec![signing_key("k1")],
            clients: vec![Client {
                client_id: "notes.notes".into(),
                secret_sha256: Some(crate::oidc::sha256_hex("s3cret")),
                redirect_uris: vec!["https://notes.example.com/cb".into()],
                allowed_groups: Vec::new(),
                require_pkce: false,
            }],
        }
    }

    #[test]
    fn requests_find_their_provider_by_host_and_longest_issuer_path() {
        let mut a = provider("https://login.example.com", "https://up");
        a.key = "a".into();
        let mut b = provider("https://login.example.com/corp", "https://up");
        b.key = "b".into();
        let rt = Runtime::build(&IdpConfig { providers: vec![a, b] });
        let (p, rest) = rt.route("Login.Example.com:443", "/corp/authorize").unwrap();
        assert_eq!((p.cfg.key.as_str(), rest.as_str()), ("b", "/authorize"));
        let (p, rest) = rt.route("login.example.com", "/authorize").unwrap();
        assert_eq!((p.cfg.key.as_str(), rest.as_str()), ("a", "/authorize"));
        let (p, _) = rt.route("login.example.com", "/corporate/x").unwrap();
        assert_eq!(p.cfg.key, "a", "/corp is a path segment, not a string prefix");
        assert!(rt.route("other.example.com", "/authorize").is_none());
    }

    #[test]
    fn a_provider_without_usable_keys_is_not_served() {
        let mut p = provider("https://login.example.com", "https://up");
        p.keys[0].pkcs8_b64 = "AAAA".into();
        assert!(Runtime::build(&IdpConfig { providers: vec![p.clone()] }).providers.is_empty());
        p.keys.clear();
        assert!(Runtime::build(&IdpConfig { providers: vec![p] }).providers.is_empty());
    }
}
