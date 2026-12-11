//! Signing the tokens portus-idp issues (RS256) and checking them again at
//! userinfo.

use base64::Engine as _;
use serde_json::Value;

use crate::config::ProviderRt;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Sign `claims` with the provider's current key. `typ` is `JWT` for ID
/// tokens and `at+jwt` for access tokens (RFC 9068).
pub fn sign(p: &ProviderRt, typ: &str, claims: &Value, now: u64) -> Result<String, String> {
    let key = p.cfg.signing_key(now).ok_or("no signing key is active")?;
    let pair = p.keys.get(&key.kid).ok_or("signing key not loaded")?;
    let header = serde_json::json!({ "alg": "RS256", "typ": typ, "kid": key.kid });
    let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
    let mut sig = vec![0u8; pair.public_modulus_len()];
    pair.sign(&aws_lc_rs::signature::RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), input.as_bytes(), &mut sig).map_err(|_| "signing failed")?;
    Ok(format!("{input}.{}", b64(&sig)))
}

/// A token this provider issued, still valid: its claims.
pub fn verify(p: &ProviderRt, token: &str, typ: &str) -> Result<Value, String> {
    let header = jsonwebtoken::decode_header(token).map_err(|e| e.to_string())?;
    if header.alg != jsonwebtoken::Algorithm::RS256 || header.typ.as_deref() != Some(typ) {
        return Err("not a token of this kind".into());
    }
    let key = header.kid.as_ref().and_then(|k| p.verify.get(k)).ok_or("unknown key")?;
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    v.set_issuer(&[&p.cfg.issuer]);
    v.validate_aud = false;
    v.leeway = 0;
    v.set_required_spec_claims(&["exp", "iss", "sub"]);
    jsonwebtoken::decode::<Value>(token, key, &v).map(|d| d.claims).map_err(|e| e.to_string())
}

/// An ID token this provider issued, expired or not: the claims of an
/// `id_token_hint` at logout (OpenID RP-Initiated Logout §2).
pub fn verify_hint(p: &ProviderRt, token: &str) -> Result<Value, String> {
    let header = jsonwebtoken::decode_header(token).map_err(|e| e.to_string())?;
    if header.alg != jsonwebtoken::Algorithm::RS256 || header.typ.as_deref().is_some_and(|t| t != "JWT") {
        return Err("not an ID token".into());
    }
    let key = header.kid.as_ref().and_then(|k| p.verify.get(k)).ok_or("unknown key")?;
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    v.set_issuer(&[&p.cfg.issuer]);
    v.validate_aud = false;
    v.validate_exp = false;
    v.set_required_spec_claims(&["iss", "sub", "aud"]);
    jsonwebtoken::decode::<Value>(token, key, &v).map(|d| d.claims).map_err(|e| e.to_string())
}

/// The claims of a JWT without checking anything: only for hints
/// (`id_token_hint`) that can force a new login but never grant one.
pub fn unverified_claims(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::provider;

    #[test]
    fn issued_tokens_verify_and_tampered_or_foreign_ones_do_not() {
        let p = ProviderRt::build(&provider("https://login.example.com", "https://up")).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let claims = serde_json::json!({ "iss": p.cfg.issuer, "sub": "u1", "exp": now + 60 });
        let token = sign(&p, "at+jwt", &claims, now).unwrap();
        assert_eq!(verify(&p, &token, "at+jwt").unwrap()["sub"], "u1");
        assert!(verify(&p, &token, "JWT").is_err(), "an access token is not an ID token");
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        parts[1] = b64(serde_json::json!({ "iss": p.cfg.issuer, "sub": "admin", "exp": now + 60 }).to_string().as_bytes());
        assert!(verify(&p, &parts.join("."), "at+jwt").is_err());
        let other = ProviderRt::build(&provider("https://login.example.com", "https://up")).unwrap();
        assert!(verify(&other, &token, "at+jwt").is_err(), "another provider's key");
        let expired = sign(&p, "at+jwt", &serde_json::json!({ "iss": p.cfg.issuer, "sub": "u1", "exp": now - 1 }), now).unwrap();
        assert!(verify(&p, &expired, "at+jwt").is_err());
        assert_eq!(unverified_claims(&expired).unwrap()["sub"], "u1");
    }

    #[test]
    fn issued_tokens_verify_with_the_published_jwks_as_a_relying_party_would() {
        let p = ProviderRt::build(&provider("https://login.example.com", "https://up")).unwrap();
        let token = sign(&p, "JWT", &serde_json::json!({ "iss": p.cfg.issuer, "sub": "u1", "aud": "c", "exp": 4_000_000_000u64 }), 1).unwrap();
        let set: jsonwebtoken::jwk::JwkSet = serde_json::from_str(&p.jwks_json).unwrap();
        let key = jsonwebtoken::DecodingKey::from_jwk(&set.keys[0]).unwrap();
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        v.set_audience(&["c"]);
        assert!(jsonwebtoken::decode::<Value>(&token, &key, &v).is_ok());
    }

    /// A JWTAuthPolicy naming the issuer verifies its access tokens with the
    /// keys the controller hands the data plane (the same JWKS as `/keys`).
    #[test]
    fn a_data_plane_accepts_issued_access_tokens_for_its_audience() {
        let p = ProviderRt::build(&provider("https://login.example.com", "https://up")).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let claims = serde_json::json!({ "iss": p.cfg.issuer, "sub": "alice", "aud": "notes.notes", "client_id": "notes.notes", "exp": now + 60 });
        let token = sign(&p, "at+jwt", &claims, now).unwrap();
        let jwks = portus_dataplane_core::jwt::Jwks::from_entries([(p.cfg.issuer.as_str(), portus_types::idp::public_jwks(&p.cfg.keys).unwrap().as_str())]);
        let (verified, exp) = portus_dataplane_core::jwt::verify_claims(&token, &p.cfg.issuer, &["notes.notes"], &jwks, now).unwrap();
        assert_eq!((verified["sub"].as_str(), exp), (Some("alice"), now + 60));
        assert!(portus_dataplane_core::jwt::verify_claims(&token, &p.cfg.issuer, &["other.app"], &jwks, now).is_none(), "another audience");
    }
}
