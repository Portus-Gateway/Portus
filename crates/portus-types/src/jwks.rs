//! Fetching an OAuth issuer's public keys (JWKS), shared by the controller
//! (JWTAuthPolicy) and the ledger (AI routes). The issuer is discovered
//! through its OpenID configuration (`/.well-known/openid-configuration` →
//! `jwks_uri`, falling back to `<issuer>/keys`, dex's path) unless the
//! caller names the JWKS URI itself.

use std::time::Duration;

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The `jwks_uri` of an OpenID configuration document.
pub fn jwks_uri_from_discovery(doc: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(doc).ok()?.get("jwks_uri")?.as_str().map(str::to_string)
}

/// Whether `body` is a JWKS: a JSON object with a non-empty `keys` array.
pub fn looks_like_jwks(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body).ok().and_then(|v| v.get("keys")?.as_array().map(|a| !a.is_empty())).unwrap_or(false)
}

/// Fetch one issuer's JWKS from `jwks_uri`, or by discovery when it is
/// `None`; the error says what failed.
pub async fn fetch(client: &reqwest::Client, issuer: &str, jwks_uri: Option<&str>) -> Result<String, String> {
    let issuer = issuer.trim_end_matches('/');
    let jwks_uri = match jwks_uri {
        Some(uri) => uri.to_string(),
        None => {
            let discovery = format!("{issuer}/.well-known/openid-configuration");
            match client.get(&discovery).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let doc = resp.text().await.map_err(|e| format!("reading {discovery}: {e}"))?;
                    jwks_uri_from_discovery(&doc).unwrap_or_else(|| format!("{issuer}/keys"))
                }
                _ => format!("{issuer}/keys"),
            }
        }
    };
    let resp = client.get(&jwks_uri).send().await.map_err(|e| format!("GET {jwks_uri}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {jwks_uri}: HTTP {}", resp.status()));
    }
    let body = resp.text().await.map_err(|e| format!("reading {jwks_uri}: {e}"))?;
    if !looks_like_jwks(&body) {
        return Err(format!("{jwks_uri} did not return a JWKS"));
    }
    Ok(body)
}

/// A client with the fetch timeout, on [`client_builder`].
pub fn client() -> reqwest::Client {
    client_builder().timeout(FETCH_TIMEOUT).build().unwrap_or_default()
}

/// The base for every outbound HTTPS client: it trusts the bundled Mozilla
/// roots (`webpki-root-certs`) and nothing from the host, because the
/// controller and ledger images are FROM scratch and have no trust store.
/// reqwest 0.13 otherwise verifies against the platform's store. Installs
/// the process's rustls crypto provider (aws-lc) when nothing has yet,
/// since reqwest needs one.
pub fn client_builder() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|der| reqwest::Certificate::from_der(der).ok());
    reqwest::Client::builder().tls_certs_only(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_documents_and_jwks_bodies_are_recognised() {
        assert_eq!(jwks_uri_from_discovery(r#"{"issuer":"https://dex.example.com","jwks_uri":"https://dex.example.com/keys"}"#), Some("https://dex.example.com/keys".into()));
        assert_eq!(jwks_uri_from_discovery("{}"), None);
        assert!(looks_like_jwks(r#"{"keys":[{"kty":"RSA","n":"x","e":"AQAB"}]}"#));
        assert!(!looks_like_jwks(r#"{"keys":[]}"#));
        assert!(!looks_like_jwks("<html>"));
    }

    #[test]
    fn every_bundled_root_is_loaded() {
        let loaded = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().filter(|der| reqwest::Certificate::from_der(der).is_ok()).count();
        assert_eq!(loaded, webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());
        assert!(loaded > 100, "only {loaded} roots bundled");
    }

    const INNER: &str = "jwks::tests::a_server_signed_by_the_ssl_cert_file_ca_is_refused";

    /// The client trusts the bundled Mozilla roots and nothing from the host:
    /// the controller and ledger images are FROM scratch and have no trust
    /// store to fall back on. A verifier that read the host's store would
    /// trust the CA named by SSL_CERT_FILE; this one must refuse it. The
    /// check re-runs this test binary with SSL_CERT_FILE set, so the
    /// variable never touches the process running the other tests.
    #[test]
    fn the_client_ignores_the_host_trust_store() {
        let (ca_pem, cert_pem, key_pem) = ca_and_localhost_leaf();
        let dir = std::env::temp_dir().join(format!("portus-jwks-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_file = dir.join("ca.pem");
        std::fs::write(&ca_file, ca_pem).unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", INNER, "--test-threads=1"])
            .env("SSL_CERT_FILE", &ca_file)
            .env("PORTUS_TEST_CERT", cert_pem)
            .env("PORTUS_TEST_KEY", key_pem)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    #[ignore = "run by the_client_ignores_the_host_trust_store with SSL_CERT_FILE set"]
    fn a_server_signed_by_the_ssl_cert_file_ca_is_refused() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::io::AsyncWriteExt;

        let cert = std::env::var("PORTUS_TEST_CERT").expect("set by the outer test");
        let key = std::env::var("PORTUS_TEST_KEY").expect("set by the outer test");
        let client = client(); // installs the crypto provider the server needs too
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                CertificateDer::pem_slice_iter(cert.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap(),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}").await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
            let result = client.get(format!("https://localhost:{port}/")).send().await;
            let err = format!("{:?}", result.expect_err("trusted a CA from the host's store"));
            assert!(err.contains("UnknownIssuer"), "refused for another reason: {err}");
        });
    }

    /// A CA and a `localhost` server certificate it signed, as PEM.
    fn ca_and_localhost_leaf() -> (String, String, String) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
        (ca_pem, leaf.pem(), leaf_key.serialize_pem())
    }
}
