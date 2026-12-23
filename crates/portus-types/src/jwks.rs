//! Fetching from URLs that user objects name: an OAuth issuer's public keys
//! (JWKS) and an AI provider's token endpoint. The controller is the one
//! place Portus fetches either. An issuer is discovered through its OpenID
//! configuration (`/.well-known/openid-configuration` → `jwks_uri`, falling
//! back to `<issuer>/keys`, dex's path) unless the caller names the JWKS URI.
//!
//! Every such request goes through [`JwksClient`]: https only (plain http
//! only to in-cluster Service names), at most a caller-set number of bytes
//! read (a JWKS: [`MAX_BODY_BYTES`]), at most [`MAX_REDIRECTS`] redirects,
//! each to https, and never to a link-local or cloud metadata address.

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

/// What kind of failure a fetch had: all a status condition may show. The
/// detail (URL, address, connect error) goes to the controller log only, so
/// an object's status cannot be used to probe which internal ports answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchClass {
    /// The URL, an address it resolves to or a redirect is outside the rules.
    Refused,
    TooLarge,
    Timeout,
    /// The HTTP status class (4 for 4xx, 5 for 5xx, ...).
    Status(u16),
    /// Not UTF-8, not a JWKS.
    Invalid,
    /// Any other transport failure: DNS, connect, TLS.
    Unreachable,
}

impl std::fmt::Display for FetchClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchClass::Refused => f.write_str("refused: https only (http only to *.svc), no link-local or metadata address, at most 3 https redirects"),
            FetchClass::TooLarge => write!(f, "answer too large"),
            FetchClass::Timeout => f.write_str("timed out"),
            FetchClass::Status(c) => write!(f, "HTTP {c}xx"),
            FetchClass::Invalid => f.write_str("not a valid answer"),
            FetchClass::Unreachable => f.write_str("unreachable"),
        }
    }
}

/// A failed fetch: [`FetchError::class`] for status, Display (with the
/// detail) for logs.
#[derive(Debug)]
pub struct FetchError {
    class: FetchClass,
    detail: String,
}

impl FetchError {
    fn new(class: FetchClass, detail: impl Into<String>) -> Self {
        Self { class, detail: detail.into() }
    }

    pub fn class(&self) -> FetchClass {
        self.class
    }

    fn from_reqwest(url: &str, e: &reqwest::Error) -> Self {
        let class = if e.is_timeout() {
            FetchClass::Timeout
        } else if e.is_redirect() {
            FetchClass::Refused
        } else {
            FetchClass::Unreachable
        };
        Self::new(class, format!("{url}: {}", error_chain(e)))
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.class, self.detail)
    }
}

/// Link-local and cloud metadata addresses: never fetched, because the URLs
/// are attacker-influenced and these hand out node credentials.
pub fn forbidden_ip(ip: IpAddr) -> bool {
    const ALIBABA_METADATA: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
    const OCI_METADATA: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 192);
    const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);
    const GCP_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254);
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4 == ALIBABA_METADATA || v4 == OCI_METADATA,
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let embeds_forbidden = |at: &[[usize; 4]]| at.iter().any(|i| forbidden_ip(IpAddr::V4(Ipv4Addr::new(o[i[0]], o[i[1]], o[i[2]], o[i[3]]))));
            // IPv4 inside IPv6 reaches the IPv4 address: mapped (::ffff:0:0/96),
            // compatible (::/96), NAT64 (64:ff9b::/96), and local-use NAT64
            // (64:ff9b:1::/48) at each RFC 6052 prefix length (byte 8 is skipped).
            match v6.segments() {
                [0, 0, 0, 0, 0, 0 | 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => embeds_forbidden(&[[12, 13, 14, 15]]),
                [0x64, 0xff9b, 1, ..] => embeds_forbidden(&[[6, 7, 9, 10], [7, 9, 10, 11], [9, 10, 11, 12], [12, 13, 14, 15]]),
                s => (s[0] & 0xffc0) == 0xfe80 || v6 == AWS_METADATA_V6 || v6 == GCP_METADATA_V6,
            }
        }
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
        "http" => Err(format!("{url}: only https (plain http only to a *.svc or *.svc.cluster.local Service)")),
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

/// `builder`, refusing at connect time any name that resolves to an address
/// [`forbidden_ip`] refuses, and with no proxy (which would resolve the name
/// itself). For a client whose URLs are checked when they are configured,
/// such as back-channel logout URIs; it does not check IP literals in URLs:
/// [`check_url`] does.
pub fn connect_guard(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder.no_proxy().dns_resolver(NoMetadataResolver)
}

/// Resolves names as the system does, and refuses a name that resolves to
/// any address [`forbidden_ip`] refuses (a public name pointing at the
/// metadata service, or rebound to it).
struct NoMetadataResolver;

impl reqwest::dns::Resolve for NoMetadataResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            // Tests serve from loopback under `*.test.svc` names, which the
            // rules allow over http. Never compiled into a release build.
            #[cfg(any(test, feature = "test-util"))]
            if host.ends_with(".test.svc") {
                return Ok(Box::new(std::iter::once(SocketAddr::from(([127, 0, 0, 1], 0)))) as reqwest::dns::Addrs);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if let Some(bad) = addrs.iter().find(|a| forbidden_ip(a.ip())) {
                return Err(format!("{host} resolves to {}, a link-local or cloud metadata address", bad.ip()).into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The HTTP client for every request to a user-named URL: the limits in
/// the module doc, the fetch timeout, no proxy (a proxy would resolve names
/// past the address check), and the bundled roots of
/// [`crate::https::client_builder`].
#[derive(Clone)]
pub struct JwksClient(reqwest::Client);

impl JwksClient {
    /// Follows up to [`MAX_REDIRECTS`] redirects, each within the rules.
    pub fn new() -> Result<Self, String> {
        Self::trusting(None)
    }

    /// Follows no redirect: for requests that carry credentials, which a
    /// redirect would hand to another server. A 3xx is returned as is.
    pub fn without_redirects() -> Result<Self, String> {
        Self::without_redirects_trusting(None)
    }

    /// [`Self::new`], also trusting the PEM CA certificates in `extra_ca`
    /// (servers with certificates from a private CA).
    pub fn trusting(extra_ca: Option<&[u8]>) -> Result<Self, String> {
        Self::build(
            reqwest::redirect::Policy::custom(|attempt| match check_redirect(attempt.url(), attempt.previous().len()) {
                Ok(()) => attempt.follow(),
                Err(e) => attempt.error(e),
            }),
            extra_ca,
        )
    }

    /// [`Self::without_redirects`], also trusting the PEM CA certificates in
    /// `extra_ca`.
    pub fn without_redirects_trusting(extra_ca: Option<&[u8]>) -> Result<Self, String> {
        Self::build(reqwest::redirect::Policy::none(), extra_ca)
    }

    fn build(redirects: reqwest::redirect::Policy, extra_ca: Option<&[u8]>) -> Result<Self, String> {
        let mut builder = connect_guard(crate::https::client_builder()).timeout(FETCH_TIMEOUT).redirect(redirects);
        if let Some(pem) = extra_ca {
            let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|e| format!("the extra CA file is not PEM ({e})"))?;
            if certs.is_empty() {
                return Err("the extra CA file holds no certificate".into());
            }
            builder = builder.tls_certs_merge(certs);
        }
        builder
            .build()
            .map(Self)
            .map_err(|e| format!("building the HTTP client for user-named URLs: {e}"))
    }

    /// A request to send with [`Self::execute`].
    pub fn request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        self.0.request(method, url)
    }

    /// Send `request` if its URL is within the rules; the status and the
    /// body, refused when it is longer than `max_bytes`.
    pub async fn execute(&self, request: reqwest::RequestBuilder, max_bytes: usize) -> Result<(u16, Vec<u8>), FetchError> {
        let request = request.build().map_err(|e| FetchError::new(FetchClass::Refused, error_chain(&e)))?;
        let url = request.url().to_string();
        check_url(request.url()).map_err(|e| FetchError::new(FetchClass::Refused, e))?;
        let mut resp = self.0.execute(request).await.map_err(|e| FetchError::from_reqwest(&url, &e))?;
        let status = resp.status().as_u16();
        let too_big = || FetchError::new(FetchClass::TooLarge, format!("{url}: the answer is larger than {max_bytes} bytes"));
        if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
            return Err(too_big());
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| FetchError::from_reqwest(&url, &e))? {
            if body.len() + chunk.len() > max_bytes {
                return Err(too_big());
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, body))
    }

    /// GET `url`; a 2xx body as text, at most [`MAX_BODY_BYTES`].
    async fn get_text(&self, url: &str) -> Result<String, FetchError> {
        let (status, body) = self.execute(self.request(reqwest::Method::GET, url), MAX_BODY_BYTES).await?;
        if !(200..300).contains(&status) {
            return Err(FetchError::new(FetchClass::Status(status / 100), format!("GET {url}: HTTP {status}")));
        }
        String::from_utf8(body).map_err(|_| FetchError::new(FetchClass::Invalid, format!("{url} did not answer UTF-8 text")))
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
/// `None`.
pub async fn fetch(client: &JwksClient, issuer: &str, jwks_uri: Option<&str>) -> Result<String, FetchError> {
    let issuer = issuer.trim_end_matches('/');
    let jwks_uri = match jwks_uri {
        Some(uri) => uri.to_string(),
        None => match client.get_text(&format!("{issuer}/.well-known/openid-configuration")).await {
            Ok(doc) => jwks_uri_from_discovery(&doc).unwrap_or_else(|| format!("{issuer}/keys")),
            Err(e) => {
                log::debug!("issuer {issuer}: discovery failed ({e}), trying {issuer}/keys");
                format!("{issuer}/keys")
            }
        },
    };
    let body = client.get_text(&jwks_uri).await?;
    if !looks_like_jwks(&body) {
        return Err(FetchError::new(FetchClass::Invalid, format!("{jwks_uri} did not return a JWKS")));
    }
    Ok(body)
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

    /// R-7: which URLs, redirects and addresses a fetch accepts.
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
            ("https://192.0.0.192/opc/v2/instance", false),
            ("https://[fe80::1]/keys", false),
            ("https://[fd00:ec2::254]/latest/meta-data", false),
            ("https://[fd20:ce::254]/computeMetadata/v1", false),
            ("https://[::ffff:169.254.169.254]/keys", false),
            ("https://[64:ff9b::a9fe:a9fe]/latest/meta-data", false),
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
        let ips: &[(&str, bool)] = &[
            ("169.254.0.1", true),
            ("192.0.0.192", true),
            ("192.0.0.193", false),
            ("10.0.0.1", false),
            ("127.0.0.1", false),
            ("8.8.8.8", false),
            ("fe80::abcd", true),
            ("febf::1", true),
            ("fec0::1", false),
            ("2001:db8::1", false),
            ("fd20:ce::254", true),
            ("fd20:ce::253", false),
            ("64:ff9b::a9fe:a9fe", true),
            ("64:ff9b::6464:64c8", true),
            ("64:ff9b::808:808", false),
            ("64:ff9b:1::a9fe:a9fe", true),
            ("64:ff9b:1:a9fe:a9:fe00::", true),
            ("64:ff9b:1:a9:fe:a9fe::", true),
            ("64:ff9b:1::808:808", false),
            ("::a9fe:a9fe", true),
            ("::ffff:a9fe:a9fe", true),
            ("::1", false),
        ];
        for (ip, bad) in ips {
            assert_eq!(forbidden_ip(ip.parse().unwrap()), *bad, "{ip}");
        }
    }

    /// A loopback server answering every request with `answer`, as
    /// `http://jwks.test.svc:<port>`.
    async fn serve(answer: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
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
        format!("http://jwks.test.svc:{port}")
    }

    #[tokio::test]
    async fn a_jwks_larger_than_the_cap_is_refused_with_or_without_a_length() {
        let client = JwksClient::new().unwrap();
        let jwks = r#"{"keys":[{"kty":"RSA","n":"x","e":"AQAB"}]}"#;
        let base = serve(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{jwks}", jwks.len())).await;
        assert_eq!(fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap(), jwks);
        let big = format!(r#"{{"keys":[{{"kty":"RSA","n":"{}","e":"AQAB"}}]}}"#, "x".repeat(MAX_BODY_BYTES));
        let base = serve(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{big}", big.len())).await;
        let err = fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap_err();
        assert_eq!(err.class(), FetchClass::TooLarge, "{err}");
        let base = serve(format!("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n{big}")).await;
        let err = fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap_err();
        assert_eq!(err.class(), FetchClass::TooLarge, "streamed without a length: {err}");
    }

    #[tokio::test]
    async fn a_redirect_off_https_is_not_followed() {
        let base = serve("HTTP/1.1 302 Found\r\nlocation: http://jwks.test.svc/keys\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()).await;
        let err = fetch(&JwksClient::new().unwrap(), "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap_err();
        assert_eq!(err.class(), FetchClass::Refused, "{err}");
        assert!(err.to_string().contains("redirects must stay on https"), "{err}");
        let plain = JwksClient::without_redirects().unwrap();
        let (status, _) = plain.execute(plain.request(reqwest::Method::POST, &format!("{base}/token")), 1024).await.unwrap();
        assert_eq!(status, 302, "a client that carries credentials follows no redirect");
    }

    #[tokio::test]
    async fn a_url_outside_the_rules_is_never_requested() {
        let client = JwksClient::new().unwrap();
        for uri in ["http://keys.example.com/keys", "https://169.254.169.254/keys", "https://[64:ff9b::a9fe:a9fe]/keys"] {
            let err = fetch(&client, "https://issuer.example.com", Some(uri)).await.unwrap_err();
            assert_eq!(err.class(), FetchClass::Refused, "{uri}: {err}");
        }
    }

    /// What status may show is the class alone: a closed port and an open
    /// one that answers 404 differ only as "unreachable" and "HTTP 4xx",
    /// never by address, port or connect error.
    #[tokio::test]
    async fn the_failure_class_names_no_address_or_port() {
        let client = JwksClient::new().unwrap();
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let err = fetch(&client, "https://issuer.example.com", Some(&format!("http://jwks.test.svc:{closed}/keys"))).await.unwrap_err();
        assert_eq!(err.class(), FetchClass::Unreachable, "{err}");
        assert!(!err.class().to_string().contains(&closed.to_string()));
        let base = serve("HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()).await;
        let err = fetch(&client, "https://issuer.example.com", Some(&format!("{base}/keys"))).await.unwrap_err();
        assert_eq!(err.class().to_string(), "HTTP 4xx");
    }
}
