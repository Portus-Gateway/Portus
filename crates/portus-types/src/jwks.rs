//! Fetching an OAuth issuer's public keys (JWKS) for the controller, the
//! one place Portus fetches them. The issuer is discovered through its
//! OpenID configuration (`/.well-known/openid-configuration` → `jwks_uri`,
//! falling back to `<issuer>/keys`, dex's path) unless the caller names the
//! JWKS URI itself.
//!
//! The URLs come from user objects, so every fetch goes through
//! [`JwksClient`]: https only (plain http only to in-cluster Service names),
//! at most [`MAX_BODY_BYTES`] read, at most [`MAX_REDIRECTS`] redirects, each
//! to https, and never to a link-local or cloud metadata address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The most of a discovery document or JWKS that is read.
pub const MAX_BODY_BYTES: usize = 1 << 20;
/// The most redirects one fetch follows.
pub const MAX_REDIRECTS: usize = 3;

/// The `jwks_uri` of an OpenID configuration document.
pub fn jwks_uri_from_discovery(doc: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(doc).ok()?.get("jwks_uri")?.as_str().map(str::to_string)
}

/// Whether `body` is a JWKS: a JSON object with a non-empty `keys` array.
pub fn looks_like_jwks(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body).ok().and_then(|v| v.get("keys")?.as_array().map(|a| !a.is_empty())).unwrap_or(false)
}

/// Link-local and cloud metadata addresses: never fetched, because a JWKS
/// URL is attacker-influenced and these hand out node credentials.
pub fn forbidden_ip(ip: IpAddr) -> bool {
    const ALIBABA_METADATA: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
    const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4 == ALIBABA_METADATA,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => forbidden_ip(IpAddr::V4(v4)),
            None => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6 == AWS_METADATA_V6,
        },
    }
}

/// Whether `url` may be fetched: https, or http to a Service name inside the
/// cluster (`*.svc`, `*.svc.cluster.local`); never to an address
/// [`forbidden_ip`] refuses.
pub fn check_url(url: &reqwest::Url) -> Result<(), String> {
    let host = url.host_str().ok_or_else(|| format!("{url} has no host"))?.to_ascii_lowercase();
    if host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok_and(forbidden_ip) {
        return Err(format!("{url}: link-local and cloud metadata addresses are never fetched"));
    }
    let host = host.trim_end_matches('.');
    match url.scheme() {
        "https" => Ok(()),
        "http" if host.ends_with(".svc") || host.ends_with(".svc.cluster.local") => Ok(()),
        "http" => Err(format!("{url}: keys are fetched over https (plain http only from a *.svc or *.svc.cluster.local Service)")),
        other => Err(format!("{url}: scheme {other} is not https")),
    }
}

/// Whether to follow the redirect to `next`, `previous` being the URLs
/// already requested (the first is the original, not a redirect).
pub fn check_redirect(next: &reqwest::Url, previous: usize) -> Result<(), String> {
    if previous > MAX_REDIRECTS {
        return Err(format!("more than {MAX_REDIRECTS} redirects"));
    }
    if next.scheme() != "https" {
        return Err(format!("redirect to {next}: redirects must stay on https"));
    }
    check_url(next)
}

/// Resolves names as the system does, and refuses a name that resolves to
/// any address [`forbidden_ip`] refuses (a public name pointing at the
/// metadata service, or rebound to it).
struct NoMetadataResolver;

impl reqwest::dns::Resolve for NoMetadataResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if let Some(bad) = addrs.iter().find(|a| forbidden_ip(a.ip())) {
                return Err(format!("{host} resolves to {}, a link-local or cloud metadata address", bad.ip()).into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The HTTP client every JWKS fetch uses: the limits in the module doc,
/// the fetch timeout, no proxy (a proxy would resolve names past the
/// address check), and the bundled roots of [`client_builder`].
#[derive(Clone)]
pub struct JwksClient(reqwest::Client);

impl JwksClient {
    pub fn new() -> Result<Self, String> {
        Self::resolving(&[])
    }

    /// As [`Self::new`], with `names` resolved to fixed addresses (tests
    /// serve keys from a loopback server under a `*.svc` name).
    pub fn resolving(names: &[(&str, SocketAddr)]) -> Result<Self, String> {
        let redirects = reqwest::redirect::Policy::custom(|attempt| match check_redirect(attempt.url(), attempt.previous().len()) {
            Ok(()) => attempt.follow(),
            Err(e) => attempt.error(e),
        });
        let builder = client_builder().timeout(FETCH_TIMEOUT).no_proxy().redirect(redirects).dns_resolver(NoMetadataResolver);
        let builder = names.iter().fold(builder, |b, (name, addr)| b.resolve(name, *addr));
        builder.build().map(Self).map_err(|e| format!("building the JWKS client: {e}"))
    }

    /// GET `url` within the limits; the body as text.
    async fn get(&self, url: &str) -> Result<String, String> {
        let parsed = reqwest::Url::parse(url).map_err(|e| format!("{url}: {e}"))?;
        check_url(&parsed)?;
        let mut resp = self.0.get(parsed).send().await.map_err(|e| format!("GET {url}: {}", error_chain(&e)))?;
        if !resp.status().is_success() {
            return Err(format!("GET {url}: HTTP {}", resp.status()));
        }
        let too_big = || format!("GET {url}: the answer is larger than {MAX_BODY_BYTES} bytes");
        if resp.content_length().is_some_and(|n| n > MAX_BODY_BYTES as u64) {
            return Err(too_big());
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| format!("reading {url}: {}", error_chain(&e)))? {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(too_big());
            }
            body.extend_from_slice(&chunk);
        }
        String::from_utf8(body).map_err(|_| format!("{url} did not answer UTF-8 text"))
    }
}

/// An error with its sources: reqwest puts the reason (a refused redirect,
/// a refused address) in the source.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        out.push_str(&format!(": {s}"));
        source = s.source();
    }
    out
}

/// Fetch one issuer's JWKS from `jwks_uri`, or by discovery when it is
/// `None`; the error says what failed.
pub async fn fetch(client: &JwksClient, issuer: &str, jwks_uri: Option<&str>) -> Result<String, String> {
    let issuer = issuer.trim_end_matches('/');
    let jwks_uri = match jwks_uri {
        Some(uri) => uri.to_string(),
        None => match client.get(&format!("{issuer}/.well-known/openid-configuration")).await {
            Ok(doc) => jwks_uri_from_discovery(&doc).unwrap_or_else(|| format!("{issuer}/keys")),
            Err(e) => {
                log::debug!("issuer {issuer}: discovery failed ({e}), trying {issuer}/keys");
                format!("{issuer}/keys")
            }
        },
    };
    let body = client.get(&jwks_uri).await?;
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

    /// R-7: which URLs, redirects and addresses a JWKS fetch accepts.
    #[test]
    fn fetches_are_https_or_in_cluster_and_never_reach_metadata_addresses() {
        let url = |u: &str| reqwest::Url::parse(u).unwrap();
        let urls: &[(&str, bool)] = &[
            ("https://dex.example.com/keys", true),
            ("https://10.0.0.7/keys", true),
            ("http://dex.example.com/keys", false),
            ("http://dex.auth.svc/keys", true),
            ("http://dex.auth.svc:5556/keys", true),
            ("http://dex.auth.svc.cluster.local/keys", true),
            ("http://DEX.AUTH.SVC.CLUSTER.LOCAL./keys", true),
            ("http://dex.auth.svc.evil.example.com/keys", false),
            ("http://10.0.0.7/keys", false),
            ("ftp://dex.example.com/keys", false),
            ("file:///etc/keys", false),
            ("https://169.254.169.254/latest/meta-data", false),
            ("https://169.254.170.2/v2/credentials", false),
            ("https://100.100.100.200/latest/meta-data", false),
            ("https://[fe80::1]/keys", false),
            ("https://[fd00:ec2::254]/latest/meta-data", false),
            ("https://[::ffff:169.254.169.254]/keys", false),
        ];
        for (u, ok) in urls {
            assert_eq!(check_url(&url(u)).is_ok(), *ok, "{u}: {:?}", check_url(&url(u)));
        }
        // (next URL, URLs requested so far including the original)
        let redirects: &[(&str, usize, bool)] = &[
            ("https://keys.example.com/a", 1, true),
            ("https://keys.example.com/a", 3, true),
            ("https://keys.example.com/a", 4, false),
            ("http://keys.example.com/a", 1, false),
            ("http://dex.auth.svc/keys", 1, false),
            ("https://169.254.169.254/", 1, false),
        ];
        for (u, previous, ok) in redirects {
            assert_eq!(check_redirect(&url(u), *previous).is_ok(), *ok, "{u} after {previous}");
        }
        let ips: &[(&str, bool)] = &[("169.254.0.1", true), ("10.0.0.1", false), ("127.0.0.1", false), ("8.8.8.8", false), ("fe80::abcd", true), ("febf::1", true), ("fec0::1", false), ("2001:db8::1", false)];
        for (ip, bad) in ips {
            assert_eq!(forbidden_ip(ip.parse().unwrap()), *bad, "{ip}");
        }
    }

    /// A loopback server answering every request with `answer`, reachable
    /// as `jwks.test.svc` through the returned client.
    async fn serve(answer: String) -> (JwksClient, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(answer.as_bytes()).await;
                });
            }
        });
        (JwksClient::resolving(&[("jwks.test.svc", addr)]).unwrap(), format!("http://jwks.test.svc:{}", addr.port()))
    }

    #[tokio::test]
    async fn a_jwks_larger_than_the_cap_is_refused_with_or_without_a_length() {
        let jwks = r#"{"keys":[{"kty":"RSA","n":"x","e":"AQAB"}]}"#;
        let (client, base) = serve(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{jwks}", jwks.len())).await;
        assert_eq!(fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap(), jwks);
        let big = format!(r#"{{"keys":[{{"kty":"RSA","n":"{}","e":"AQAB"}}]}}"#, "x".repeat(MAX_BODY_BYTES));
        let (client, base) = serve(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{big}", big.len())).await;
        let err = fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        let (client, base) = serve(format!("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n{big}")).await;
        let err = fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap_err();
        assert!(err.contains("larger than"), "streamed without a length: {err}");
    }

    #[tokio::test]
    async fn a_redirect_off_https_is_not_followed() {
        let (client, base) = serve("HTTP/1.1 302 Found\r\nlocation: http://jwks.test.svc/keys\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()).await;
        let err = fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap_err();
        assert!(err.contains("redirects must stay on https"), "{err}");
    }

    #[tokio::test]
    async fn a_jwks_uri_outside_the_rules_is_never_requested() {
        let client = JwksClient::new().unwrap();
        for uri in ["http://keys.example.com/keys", "https://169.254.169.254/keys"] {
            let err = fetch(&client, "https://issuer.example.com", Some(uri)).await.unwrap_err();
            assert!(err.starts_with(uri), "{uri}: {err}");
        }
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
