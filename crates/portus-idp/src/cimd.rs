//! Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document,
//! what MCP clients use): a client id that is an https URL, serving the
//! client's metadata as JSON. portus-idp fetches it when the client first
//! shows up and treats the client as public (PKCE, no secret).
//!
//! The fetch is the server reaching a URL a stranger chose, so it is fenced:
//! only hosts the IdentityProvider names, only public addresses (the name is
//! resolved once and the connection pinned to that address, so a second
//! lookup cannot swap in an internal one), no redirects, 5 s, 5 KiB.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portus_types::idp::Client;
use reqwest::Url;
use serde::Deserialize;

/// How long a fetched document is trusted.
const CACHE_FOR: Duration = Duration::from_secs(3600);
const MAX_BYTES: usize = 5 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);

/// A client known by its metadata document.
#[derive(Debug, Clone, PartialEq)]
pub struct MetadataClient {
    pub client: Client,
    /// `client_name`, or the host when the document gives none.
    pub name: String,
    pub host: String,
}

#[derive(Deserialize)]
struct Document {
    client_id: String,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

pub struct Fetcher {
    cache: Mutex<HashMap<String, (Arc<MetadataClient>, Instant)>>,
    /// Tests serve documents from 127.0.0.1 over http.
    allow_private: bool,
}

impl Fetcher {
    pub fn new() -> Self {
        Self { cache: Mutex::new(HashMap::new()), allow_private: false }
    }

    #[cfg(test)]
    pub fn allowing_private() -> Self {
        Self { cache: Mutex::new(HashMap::new()), allow_private: true }
    }

    /// The client `client_id` names, when it is a URL on one of `hosts`
    /// serving a valid document. Ok(None): not a metadata-document client id.
    pub async fn client(&self, hosts: &[String], client_id: &str) -> Result<Option<Arc<MetadataClient>>, String> {
        if hosts.is_empty() || !client_id.contains("://") {
            return Ok(None);
        }
        if let Some((c, at)) = self.cache.lock().ok().and_then(|m| m.get(client_id).cloned())
            && at.elapsed() < CACHE_FOR
        {
            return Ok(Some(c));
        }
        let (url, host) = self.check_url(hosts, client_id)?;
        let c = Arc::new(self.fetch(&url, &host, client_id).await?);
        if let Ok(mut m) = self.cache.lock() {
            if m.len() > 10_000 {
                m.clear();
            }
            m.insert(client_id.to_string(), (c.clone(), Instant::now()));
        }
        Ok(Some(c))
    }

    fn check_url(&self, hosts: &[String], client_id: &str) -> Result<(Url, String), String> {
        let url = Url::parse(client_id).map_err(|e| format!("client id is not a URL: {e}"))?;
        let scheme_ok = url.scheme() == "https" || (self.allow_private && url.scheme() == "http");
        if !scheme_ok || url.as_str() != client_id || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() || url.path() == "/" {
            return Err("a client id URL must be a canonical https URL with a path, without credentials or fragment".into());
        }
        let host = url.host_str().ok_or("client id URL has no host")?.to_ascii_lowercase();
        if host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok() && !self.allow_private {
            return Err("a client id URL must name a host, not an address".into());
        }
        if !host_allowed(hosts, &host) {
            return Err(format!("client id host {host} is not allowed by this issuer"));
        }
        Ok((url, host))
    }

    async fn fetch(&self, url: &Url, host: &str, client_id: &str) -> Result<MetadataClient, String> {
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await.map_err(|e| format!("{host}: {e}"))?.collect();
        if addrs.is_empty() {
            return Err(format!("{host} does not resolve"));
        }
        if !self.allow_private && addrs.iter().any(|a| !is_public(a.ip())) {
            return Err(format!("{host} resolves to a non-public address"));
        }
        let http = portus_types::https::client_builder()
            .resolve(host, addrs[0])
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        let mut resp = http.get(url.clone()).header("accept", "application/json").send().await.map_err(|e| format!("{client_id}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("{client_id}: HTTP {}", resp.status()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| format!("{client_id}: {e}"))? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BYTES {
                return Err(format!("{client_id}: document larger than {MAX_BYTES} bytes"));
            }
        }
        let doc: Document = serde_json::from_slice(&body).map_err(|e| format!("{client_id}: {e}"))?;
        validate(doc, client_id, host)
    }
}

fn validate(doc: Document, client_id: &str, host: &str) -> Result<MetadataClient, String> {
    if doc.client_id != client_id {
        return Err("the document names another client_id".into());
    }
    match doc.token_endpoint_auth_method.as_deref() {
        None | Some("none") => {}
        Some(m) => return Err(format!("token_endpoint_auth_method {m} is not supported (only none)")),
    }
    let uri_ok = |u: &String| Url::parse(u).is_ok_and(|p| p.fragment().is_none());
    if doc.redirect_uris.is_empty() || !doc.redirect_uris.iter().all(uri_ok) || !doc.post_logout_redirect_uris.iter().all(uri_ok) {
        return Err("redirect_uris must be absolute URIs without fragments".into());
    }
    let name = doc.client_name.map(|n| n.chars().filter(|c| !c.is_control()).take(80).collect::<String>()).filter(|n| !n.trim().is_empty()).unwrap_or_else(|| host.to_string());
    Ok(MetadataClient {
        client: Client {
            client_id: client_id.to_string(),
            secret_sha256: None,
            redirect_uris: doc.redirect_uris,
            allowed_groups: Vec::new(),
            require_pkce: true,
            post_logout_redirect_uris: doc.post_logout_redirect_uris,
            exchange_agents: Vec::new(),
            backchannel_logout_uri: None,
        },
        name,
        host: host.to_string(),
    })
}

/// Whether `host` matches one of the patterns: exact, `*.suffix` (a proper
/// subdomain) or `*`.
pub fn host_allowed(patterns: &[String], host: &str) -> bool {
    patterns.iter().any(|p| match p.strip_prefix("*.") {
        _ if p == "*" => true,
        Some(suffix) => host.len() > suffix.len() + 1 && host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.',
        None => p == host,
    })
}

/// Addresses a fetch on a stranger's behalf may reach: not loopback,
/// private, link-local, shared, documentation or otherwise special.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_v4(v4),
            None => public_v6(v6),
        },
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] == 0x64 && s[1] == 0xff9b)
        || s[0] == 0x2001 && s[1] == 0x0db8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_patterns_match_exact_hosts_proper_subdomains_or_anything() {
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(host_allowed(&p(&["claude.ai"]), "claude.ai"));
        assert!(!host_allowed(&p(&["claude.ai"]), "evilclaude.ai"));
        assert!(host_allowed(&p(&["*.example.com"]), "a.example.com"));
        assert!(!host_allowed(&p(&["*.example.com"]), "example.com"));
        assert!(!host_allowed(&p(&["*.example.com"]), "badexample.com"));
        assert!(host_allowed(&p(&["*"]), "anything.test"));
        assert!(!host_allowed(&[], "claude.ai"));
    }

    #[test]
    fn only_public_addresses_may_be_fetched() {
        for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::a00:1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "160.79.104.10", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn client_id_urls_must_be_canonical_https_with_a_path_on_an_allowed_host() {
        let f = Fetcher::new();
        let hosts = vec!["claude.ai".to_string()];
        assert!(f.check_url(&hosts, "https://claude.ai/oauth/mcp-oauth-client-metadata").is_ok());
        for bad in [
            "http://claude.ai/meta",
            "https://claude.ai/",
            "https://claude.ai",
            "https://user@claude.ai/meta",
            "https://claude.ai/meta#x",
            "https://claude.ai/a/../meta",
            "https://evil.example/meta",
            "https://127.0.0.1/meta",
            "https://CLAUDE.ai/meta",
        ] {
            assert!(f.check_url(&hosts, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn documents_must_name_themselves_and_be_public_clients() {
        let doc = |v: serde_json::Value| serde_json::from_value::<Document>(v).unwrap();
        let id = "https://app.example/meta";
        let ok = validate(doc(serde_json::json!({ "client_id": id, "client_name": "App\u{7}", "redirect_uris": ["http://127.0.0.1:3000/cb"] })), id, "app.example").unwrap();
        assert_eq!((ok.name.as_str(), ok.client.require_pkce, ok.client.secret_sha256.is_none()), ("App", true, true));
        assert!(validate(doc(serde_json::json!({ "client_id": "https://other/meta", "redirect_uris": ["https://a/cb"] })), id, "app.example").is_err());
        assert!(validate(doc(serde_json::json!({ "client_id": id, "redirect_uris": ["https://a/cb"], "token_endpoint_auth_method": "client_secret_basic" })), id, "app.example").is_err());
        assert!(validate(doc(serde_json::json!({ "client_id": id, "redirect_uris": [] })), id, "app.example").is_err());
        assert!(validate(doc(serde_json::json!({ "client_id": id, "redirect_uris": ["https://a/cb#f"] })), id, "app.example").is_err());
        assert_eq!(validate(doc(serde_json::json!({ "client_id": id, "redirect_uris": ["https://a/cb"] })), id, "app.example").unwrap().name, "app.example");
    }
}
