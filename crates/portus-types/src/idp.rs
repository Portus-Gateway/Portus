//! The configuration the controller hands portus-idp: every IdentityProvider
//! with its upstream, signing keys and registered clients, as one JSON
//! document in a Secret (`config.json`) that portus-idp watches. The
//! controller owns everything here; portus-idp only reads it.

use serde::{Deserialize, Serialize};

/// The whole document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IdpConfig {
    #[serde(default)]
    pub providers: Vec<Provider>,
}

/// One IdentityProvider.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Provider {
    /// `namespace/name` of the IdentityProvider, for logs.
    pub key: String,
    /// The issuer URL, no trailing slash. Requests are matched to a provider
    /// by its host and path prefix.
    pub issuer: String,
    pub upstream: Upstream,
    /// Upstream claim the `groups` claim is copied from.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    pub access_ttl_secs: u64,
    pub id_ttl_secs: u64,
    /// How long a browser session at the issuer lasts.
    pub session_ttl_secs: u64,
    /// Newest last. The signing key is the newest whose `sign_from_unix`
    /// has passed; all are published in the JWKS.
    #[serde(default)]
    pub keys: Vec<SigningKey>,
    #[serde(default)]
    pub clients: Vec<Client>,
}

fn default_groups_claim() -> String {
    "groups".to_string()
}

/// The upstream OpenID provider logins are handed to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Upstream {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// An RSA signing key (RS256).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SigningKey {
    pub kid: String,
    /// PKCS#8 DER, standard base64.
    pub pkcs8_b64: String,
    /// When the key was created (unix seconds).
    pub created_unix: u64,
    /// When the issuer starts signing with it (unix seconds). A new key is
    /// published before it signs, so every verifier has it first.
    pub sign_from_unix: u64,
}

/// A registered OIDCClient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Client {
    pub client_id: String,
    /// Hex SHA-256 of the client secret; None for a public client.
    #[serde(default)]
    pub secret_sha256: Option<String>,
    pub redirect_uris: Vec<String>,
    /// Users must be in one of these groups; empty = anyone.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// A code request without PKCE (S256) is refused.
    pub require_pkce: bool,
}

impl SigningKey {
    /// The key's public half as a JWK (RS256).
    pub fn public_jwk(&self) -> Result<serde_json::Value, String> {
        use aws_lc_rs::signature::KeyPair as _;
        use base64::Engine as _;
        let der = base64::engine::general_purpose::STANDARD.decode(&self.pkcs8_b64).map_err(|e| format!("key {}: {e}", self.kid))?;
        let pair = aws_lc_rs::rsa::KeyPair::from_pkcs8(&der).map_err(|e| format!("key {}: {e}", self.kid))?;
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let public = pair.public_key();
        Ok(serde_json::json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
            "n": b64(public.modulus().big_endian_without_leading_zero()),
            "e": b64(public.exponent().big_endian_without_leading_zero()),
        }))
    }
}

/// The JWKS of `keys`: what the issuer serves at `/keys` and what the
/// controller hands data planes for JWTAuthPolicy.
pub fn public_jwks(keys: &[SigningKey]) -> Result<String, String> {
    let keys = keys.iter().map(SigningKey::public_jwk).collect::<Result<Vec<_>, _>>()?;
    Ok(serde_json::json!({ "keys": keys }).to_string())
}

impl Provider {
    /// The key to sign with at `now`: the newest whose time has come.
    pub fn signing_key(&self, now_unix: u64) -> Option<&SigningKey> {
        self.keys.iter().filter(|k| k.sign_from_unix <= now_unix).max_by_key(|k| (k.sign_from_unix, k.created_unix))
    }

    pub fn client(&self, client_id: &str) -> Option<&Client> {
        self.clients.iter().find(|c| c.client_id == client_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(kid: &str, created: u64, from: u64) -> SigningKey {
        SigningKey { kid: kid.into(), pkcs8_b64: String::new(), created_unix: created, sign_from_unix: from }
    }

    #[test]
    fn a_published_key_signs_only_once_its_time_has_come() {
        let p = Provider { keys: vec![key("old", 0, 0), key("new", 100, 200)], ..Default::default() };
        assert_eq!(p.signing_key(150).unwrap().kid, "old", "published but not yet signing");
        assert_eq!(p.signing_key(200).unwrap().kid, "new");
        assert!(Provider::default().signing_key(1).is_none());
    }

    #[test]
    fn the_document_round_trips_and_defaults_missing_lists() {
        let doc: IdpConfig = serde_json::from_str(
            r#"{"providers":[{"key":"portus/corp","issuer":"https://login.example.com","upstream":{"issuer":"https://okta","client_id":"c","client_secret":"s"},"access_ttl_secs":3600,"id_ttl_secs":3600,"session_ttl_secs":28800}]}"#,
        )
        .unwrap();
        let p = &doc.providers[0];
        assert_eq!(p.groups_claim, "groups");
        assert!(p.clients.is_empty() && p.keys.is_empty() && p.upstream.scopes.is_empty());
        assert_eq!(serde_json::from_str::<IdpConfig>(&serde_json::to_string(&doc).unwrap()).unwrap(), doc);
    }
}
