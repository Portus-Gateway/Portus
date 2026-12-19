//! What portus-idp serves, built from the controller's [`IdpConfig`]: each
//! provider with its signing keys loaded and its JWKS ready to send.

use std::collections::HashMap;
use std::sync::Arc;

use aws_lc_rs::rsa::KeyPair;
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
    /// Encrypts the upstream's refresh tokens at rest; None without a key,
    /// and then none are kept.
    token_key: Option<aws_lc_rs::aead::LessSafeKey>,
    /// Verifies workload (SPIFFE) certificates; None without workload CAs,
    /// and then no workload logs in by certificate.
    pub workload_roots: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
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
        for k in &cfg.keys {
            let der = base64::engine::general_purpose::STANDARD.decode(&k.pkcs8_b64).map_err(|e| format!("key {}: {e}", k.kid))?;
            let pair = KeyPair::from_pkcs8(&der).map_err(|e| format!("key {}: {e}", k.kid))?;
            let jwk = k.public_jwk()?;
            let (n, e) = (jwk["n"].as_str().unwrap_or_default(), jwk["e"].as_str().unwrap_or_default());
            verify.insert(k.kid.clone(), jsonwebtoken::DecodingKey::from_rsa_components(n, e).map_err(|e| format!("key {}: {e}", k.kid))?);
            keys.insert(k.kid.clone(), Arc::new(pair));
        }
        let digest = <sha2::Sha256 as sha2::Digest>::digest(cfg.issuer.as_bytes());
        let cookie_tag = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
        let token_key = match cfg.token_key_b64.as_str() {
            "" => None,
            k => {
                let raw = base64::engine::general_purpose::STANDARD.decode(k).map_err(|e| format!("token key: {e}"))?;
                let key = aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_256_GCM, &raw).map_err(|_| "token key is not 32 bytes".to_string())?;
                Some(aws_lc_rs::aead::LessSafeKey::new(key))
            }
        };
        let (workload_roots, warnings) = crate::certs::workload_roots(&cfg.workload_cas);
        for w in warnings {
            log::warn!("{}: {w}", cfg.key);
        }
        Ok(Self { cfg: cfg.clone(), host, path, keys, verify, jwks_json: portus_types::idp::public_jwks(&cfg.keys)?, cookie_tag, token_key, workload_roots })
    }

    /// Encrypt an upstream secret for the store: base64url(nonce || ciphertext),
    /// bound to this provider. None without a key.
    pub fn seal(&self, plain: &str) -> Option<String> {
        use aws_lc_rs::aead::{Aad, Nonce, NONCE_LEN};
        let key = self.token_key.as_ref()?;
        let nonce: [u8; NONCE_LEN] = rand::random();
        let mut buf = plain.as_bytes().to_vec();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(self.cfg.issuer.as_bytes()), &mut buf).ok()?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(out))
    }

    /// The plain text of [`Self::seal`]'s output; None if it does not open
    /// with this provider's key.
    pub fn open(&self, sealed: &str) -> Option<String> {
        use aws_lc_rs::aead::{Aad, Nonce, NONCE_LEN};
        let key = self.token_key.as_ref()?;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sealed).ok()?;
        if raw.len() < NONCE_LEN {
            return None;
        }
        let (nonce, ct) = raw.split_at(NONCE_LEN);
        let mut buf = ct.to_vec();
        let plain = key.open_in_place(Nonce::try_assume_unique_for_key(nonce).ok()?, Aad::from(self.cfg.issuer.as_bytes()), &mut buf).ok()?;
        String::from_utf8(plain.to_vec()).ok()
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
            upstream: Upstream {
                issuer: upstream.into(),
                client_id: "up-client".into(),
                client_secret: "up-secret".into(),
                scopes: vec!["openid".into(), "email".into()],
                revalidate: true,
                access_token_claims: Vec::new(),
                userinfo_claims: Vec::new(),
                access_token_audience: None,
                logout: None,
            },
            groups_claim: "groups".into(),
            access_ttl_secs: 3600,
            id_ttl_secs: 3600,
            session_ttl_secs: 3600,
            refresh_ttl_secs: 86_400,
            token_key_b64: base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
            keys: vec![signing_key("k1")],
            clients: vec![Client {
                client_id: "notes.notes".into(),
                secret_sha256: Some(crate::oidc::sha256_hex("s3cret")),
                redirect_uris: vec!["https://notes.example.com/cb".into()],
                allowed_groups: Vec::new(),
                require_pkce: false,
                post_logout_redirect_uris: vec!["https://notes.example.com/bye".into()],
                exchange_agents: Vec::new(),
                backchannel_logout_uri: None,
            }],
            client_metadata_hosts: Vec::new(),
            agents: Vec::new(),
            workload_cas: Vec::new(),
        }
    }

    #[test]
    fn sealed_upstream_tokens_open_only_with_their_provider_s_key_and_issuer() {
        let p = ProviderRt::build(&provider("https://login.example.com", "https://up")).unwrap();
        let sealed = p.seal("upstream-refresh").unwrap();
        assert!(!sealed.contains("upstream-refresh"));
        assert_ne!(p.seal("upstream-refresh").unwrap(), sealed, "a fresh nonce each time");
        assert_eq!(p.open(&sealed).as_deref(), Some("upstream-refresh"));
        let mut other = provider("https://other.example.com", "https://up");
        other.key = "other".into();
        assert_eq!(ProviderRt::build(&other).unwrap().open(&sealed), None, "same key, another issuer");
        let mut keyless = provider("https://login.example.com", "https://up");
        keyless.token_key_b64 = String::new();
        assert_eq!(ProviderRt::build(&keyless).unwrap().seal("x"), None);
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
