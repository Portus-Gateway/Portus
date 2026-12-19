//! One request's decisions, independent of the network stack.
//!
//! A stack adapter extracts [`RequestFacts`] from its own request object, calls
//! [`plan_request`] once per request and then either writes the [`Reply`] or
//! forwards the request as the [`Forward`] plan says. Everything the Gateway
//! API decides before a byte reaches a backend lives here: listener
//! isolation, misdirected-request detection, redirects, CORS, IP filtering,
//! body limits, authentication, weighted backend choice, timeouts, URL
//! rewrites, mirrors, rate limits, circuit breakers and connection limits.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::auth::{validate_api_key, validate_basic_auth};
use crate::circuit_breaker::{CircuitBreaker, ConnectionLimiter};
use crate::metrics::{ProxyMetrics, RouteMetrics};
use crate::pool::Pool;
use crate::rate_limiter::RateLimiterMode;
use crate::ai::scan::{FieldScanner, Progress, Scalar};
use crate::router::{
    cors_allow_origin_value, cors_headers_value, cors_methods_value, cors_origin_matches,
    detect_misdirected_request, extract_client_ip, header_str, listener_scheme_and_port,
    lookup_domain_wildcard_bucket, select_listener_bucket, select_weighted_backend,
    spawn_mirror_request, BackendTlsInfo, BodyFields, ClientIdentity, CorsConfig, ListenerBucket,
    HostRoutes, PathRoute, ProxySnapshot, RequestHeaders, DEFAULT_MAX_REQUEST_BODY_BYTES,
};
use crate::ext_auth::{Decision, Original};
use crate::jwt::JwtRefusal;
use crate::readiness::unix_now;
use crate::types::{AuthConfig, BackendProtocol};

/// The empty mutation list, shared so an auth mutation allocates nothing for it.
static NO_HEADERS: std::sync::LazyLock<Arc<Vec<(HeaderName, HeaderValue)>>> = std::sync::LazyLock::new(|| Arc::new(Vec::new()));

/// What the stack knows about a request before routing.
pub struct RequestFacts<'a, H: RequestHeaders + ?Sized> {
    /// Request host without a port (from `Host`, else the URI authority).
    pub host: &'a str,
    pub path: &'a str,
    /// Path plus query as it appeared on the request line.
    pub path_and_query: &'a str,
    pub query: Option<&'a str>,
    /// Method name as it appeared on the request line (`GET`, `POST`, ...).
    pub method: &'a str,
    pub headers: &'a H,
    /// Port of the listener socket the connection arrived on.
    pub local_port: u16,
    /// The connection is TLS-terminated by this data plane.
    pub socket_is_tls: bool,
    /// SNI from the TLS handshake, if any.
    pub sni: Option<&'a str>,
    /// Peer address of the connection.
    pub peer_ip: Option<IpAddr>,
    /// Thumbprint ([`crate::jwt::cert_thumbprint`]) of the client certificate
    /// the TLS connection presented, if any.
    pub client_cert: Option<&'a str>,
    /// Fields the body scanner extracted, on the second pass after a
    /// [`Plan::NeedsBody`]. `None` on the first pass.
    pub body_fields: Option<&'a BodyFields>,
    /// The network stack knows the request body is empty: its stream ended
    /// with the headers.
    pub body_ended: bool,
}

/// The routes for this host match on request body fields: scan the body for
/// `keys` (holding at most `max_bytes`), then plan again with
/// [`RequestFacts::body_fields`] set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyNeed {
    pub keys: &'static [&'static str],
    pub max_bytes: usize,
}

/// Where a host with OAuth-protected AI routes publishes its metadata.
pub const OAUTH_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";

/// Top-level JSON keys an AI route can match on: the LLM ones (`model`,
/// `stream`, `max_tokens`) and the MCP ones (`method`, `id`, `params`, the
/// last read inside so `params.name` becomes the `tool` field).
pub const AI_BODY_KEYS: &[&str] = &["model", "stream", "max_tokens", "method", "id", "params"];

/// The scanner a network stack runs over a request body for [`BodyNeed`].
/// Strict, so [`unreadable_body`] can tell when a server would read the
/// body differently; `params` is read inside for `name` at any size.
pub fn body_scanner(need: &BodyNeed) -> FieldScanner {
    FieldScanner::new(need.keys).strict().reading_inside("params", &["name"])
}

/// Why a JSON-RPC server could read the scanned body differently from the
/// fields the scanner extracted, naming the problem: a batch, not an
/// object, invalid or cut-off JSON, data after the object, a key with an
/// escape, or a repeated key, `params.name` included. An empty body has
/// nothing to disagree on. Call once the scanner finished or the body ended.
pub fn unreadable_body(scanner: &FieldScanner) -> Option<String> {
    match scanner.progress() {
        Progress::Invalid => Some(scanner.invalid_reason().unwrap_or("the body is not valid JSON").into()),
        Progress::NeedMore if scanner.consumed() == 0 => None,
        Progress::NeedMore => Some("the body ends before its JSON object closes".into()),
        Progress::Complete => scanner.ambiguity().map(str::to_string),
    }
}

/// Turn what the scanner found into the request's body fields: scalars as
/// text, `id` as JSON text so a refusal can echo it verbatim, and `tool`
/// from a `params` object that closed with a string `name`. Compound values
/// are otherwise not fields.
pub fn body_fields_from(scanner: &FieldScanner, need: &BodyNeed) -> BodyFields {
    let mut fields: BodyFields = Vec::with_capacity(need.keys.len());
    for &key in need.keys {
        let value = match (key, scanner.get(key)) {
            ("id", Some(Scalar::Str(s))) => serde_json::to_string(s).unwrap_or_default(),
            ("params", _) => {
                let params = scanner.inner().filter(|p| p.progress() == Progress::Complete);
                if let Some(Scalar::Str(tool)) = params.and_then(|p| p.get("name")) {
                    fields.push(("tool", tool.clone()));
                }
                continue;
            }
            (_, Some(Scalar::Str(s))) => s.clone(),
            (_, Some(Scalar::Bool(b))) => b.to_string(),
            (_, Some(Scalar::Num(n))) => n.clone(),
            (_, Some(Scalar::Null)) => "null".to_string(),
            (_, Some(Scalar::Compound | Scalar::Raw(_)) | None) => continue,
        };
        fields.push((key, value));
    }
    fields
}
/// Bytes of a request body held while scanning for [`AI_BODY_KEYS`]; larger
/// bodies are refused with 413. Anthropic and OpenAI SDKs put `model` after
/// `messages`, so a 200k-token prompt puts it ~800 KB in.
pub const AI_BODY_SCAN_LIMIT: usize = 8 * 1024 * 1024;

/// Whether the request may carry a body. HTTP/2 makes Content-Length
/// optional, so only a stream that already ended or a zero length rules one
/// out.
fn has_request_body<H: RequestHeaders + ?Sized>(facts: &RequestFacts<'_, H>) -> bool {
    !facts.body_ended && header_str(facts.headers, "content-length").is_none_or(|cl| cl.trim() != "0")
}

/// A response the data plane sends itself instead of proxying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    /// Whether the downstream connection may be reused afterwards.
    pub keepalive: bool,
}

impl Reply {
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: vec![(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"))],
            body: Bytes::new(),
            keepalive: true,
        }
    }

    /// A JSON body with its Content-Length set; `empty` pins the length to
    /// zero, so a body assigned afterwards would never reach the client.
    pub fn json(status: u16, body: String) -> Self {
        Self {
            status,
            headers: vec![
                (http::header::CONTENT_LENGTH, HeaderValue::from(body.len())),
                (http::header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            ],
            body: Bytes::from(body),
            keepalive: true,
        }
    }

    pub fn text(status: u16, body: &'static str) -> Self {
        Self {
            status,
            headers: vec![(http::header::CONTENT_LENGTH, HeaderValue::from(body.len()))],
            body: Bytes::from_static(body.as_bytes()),
            keepalive: true,
        }
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }
}

/// Header mutations (add, set, remove) for one direction.
#[derive(Debug, Clone)]
pub struct HeaderMutations {
    pub add: Arc<Vec<(HeaderName, HeaderValue)>>,
    pub set: Arc<Vec<(HeaderName, HeaderValue)>>,
    pub remove: Arc<Vec<HeaderName>>,
}

/// The header operations a stack's request/response object must offer so
/// the core can apply mutations to it. `http::HeaderMap` implements it; a
/// stack whose header type is not a plain map wraps it.
pub trait HeaderSink {
    fn get(&self, name: &HeaderName) -> Option<&[u8]>;
    /// Replace every value of `name` with `value`.
    fn insert(&mut self, name: HeaderName, value: HeaderValue);
    /// Add another value for `name`, keeping existing ones.
    fn append(&mut self, name: HeaderName, value: HeaderValue);
    fn remove(&mut self, name: &HeaderName);
}

impl HeaderSink for HeaderMap {
    fn get(&self, name: &HeaderName) -> Option<&[u8]> {
        HeaderMap::get(self, name).map(|v| v.as_bytes())
    }
    fn insert(&mut self, name: HeaderName, value: HeaderValue) {
        HeaderMap::insert(self, name, value);
    }
    fn append(&mut self, name: HeaderName, value: HeaderValue) {
        HeaderMap::append(self, name, value);
    }
    fn remove(&mut self, name: &HeaderName) {
        HeaderMap::remove(self, name);
    }
}

impl HeaderMutations {
    /// Apply removes, then sets (overwrite), then adds (comma-append when the
    /// header exists, as the Gateway API defines `add`).
    pub fn apply<H: HeaderSink>(&self, headers: &mut H) {
        for name in self.remove.iter() {
            headers.remove(name);
        }
        for (name, value) in self.set.iter() {
            headers.insert(name.clone(), value.clone());
        }
        for (name, value) in self.add.iter() {
            let merged = match headers.get(name) {
                Some(existing) => appended_value(existing, value),
                None => value.clone(),
            };
            headers.insert(name.clone(), merged);
        }
    }
}

/// `existing,value` as one header value (Gateway API `add` semantics).
pub fn appended_value(existing: &[u8], value: &HeaderValue) -> HeaderValue {
    let mut merged = Vec::with_capacity(existing.len() + 1 + value.len());
    merged.extend_from_slice(existing);
    merged.push(b',');
    merged.extend_from_slice(value.as_bytes());
    HeaderValue::from_bytes(&merged).unwrap_or_else(|_| value.clone())
}

/// Everything the stack needs to proxy one request and account for it.
pub struct Forward {
    pub service_name: Arc<str>,
    pub port: u16,
    /// The endpoint pool for the chosen backend, if it has endpoints.
    pub pool: Option<Arc<Pool>>,
    /// BackendTLSPolicy for the chosen backend; overrides `upstream_tls`.
    pub backend_tls: Option<Arc<BackendTlsInfo>>,
    /// Client certificate this Gateway presents to TLS backends.
    pub client_identity: Option<Arc<ClientIdentity>>,
    pub upstream_tls: bool,
    pub upstream_sni: Arc<str>,
    pub upstream_verify: bool,
    pub protocol: BackendProtocol,
    pub connect_timeout: Option<Duration>,
    /// Read timeout after the route's `backendRequest` / `request` timeouts
    /// have been folded in.
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    /// Overall deadline for the request (HTTPRoute `timeouts.request`).
    pub request_timeout: Option<Duration>,
    /// A route timeout is configured, so upstream timeouts are 504 not 502.
    pub has_timeout: bool,
    pub max_retries: u32,
    pub retry_on: Arc<Vec<String>>,
    pub retry_codes: Arc<Vec<u16>>,
    /// Effective request body limit (route policy or the global default).
    pub max_request_body_bytes: u64,
    /// Header changes the listener's filters made (GEP-5224), applied first.
    pub listener_headers: Option<HeaderMutations>,
    pub request_headers: HeaderMutations,
    /// Headers the route's authentication sets from the verified identity
    /// (JWT claims, the ExtAuth service's answer), applied after
    /// `request_headers`. The headers it owns are removed first so a client
    /// cannot supply them.
    pub auth_headers: Option<HeaderMutations>,
    pub response_headers: HeaderMutations,
    pub rewrite_path: Option<String>,
    pub rewrite_hostname: Option<Arc<str>>,
    /// CORS for a simple/actual request: the matched Origin, its config and
    /// whether the request carried credentials.
    pub cors: Option<(String, Arc<CorsConfig>, bool)>,
    pub circuit_breaker: Option<Arc<CircuitBreaker>>,
    /// Acquired connection-limit slot; the stack must release it when done.
    pub connection_limiter: Option<Arc<ConnectionLimiter>>,
    /// Request counter and latency histogram for this service and protocol,
    /// resolved once per endpoint pool.
    pub metrics: Arc<RouteMetrics>,
    /// The AI provider behind the route, when there is one: the adapter
    /// reads token usage from the response and records the request.
    pub ai: Option<crate::router::AiBackend>,
    /// The request's span when tracing is on: the stack sends its
    /// `traceparent` to the backend and ends it where the request is counted.
    pub trace: Option<crate::otel::Span>,
}

impl Forward {
    /// Set the backend's `traceparent` to this request's span. A client
    /// `tracestate` without a valid `traceparent` belongs to no trace the
    /// backend will see, so it is dropped.
    pub fn apply_trace<H: HeaderSink>(&self, headers: &mut H) {
        if let Some(span) = &self.trace {
            headers.insert(HeaderName::from_static(crate::otel::TRACEPARENT), span.traceparent());
            if !span.continued() {
                headers.remove(&HeaderName::from_static(crate::otel::TRACESTATE));
            }
        }
    }

    /// Count the request in the route's metrics and end its span.
    pub fn finish(&self, status: u16) {
        self.metrics.count(status);
        if let Some(span) = &self.trace {
            span.end(status);
        }
    }
}

/// Label for the protocol dimension of the request metrics.
pub fn protocol_label(protocol: BackendProtocol) -> &'static str {
    match protocol {
        BackendProtocol::Http => "http",
        BackendProtocol::Grpc => "grpc",
        BackendProtocol::H2c => "h2c",
        BackendProtocol::WebSocket => "ws",
    }
}

pub enum Plan {
    Respond(Reply),
    Forward(Box<Forward>),
    NeedsBody(BodyNeed),
}

/// Where a request's routes are.
pub enum RouteLookup<'a> {
    /// HTTPS whose Host header claims another listener than its SNI chose:
    /// answer 421 before any routing.
    Misdirected,
    /// The listener claiming the request (if any) and its routes for the
    /// host (if any).
    Found { bucket: Option<&'a ListenerBucket>, host_routes: Option<&'a HostRoutes> },
}

/// Find the routes a request to `host` (lowercase) on `local_port` is
/// matched against: the most specific listener claiming the host, then its
/// exact, wildcard or catch-all host routes.
pub fn lookup_routes<'a>(snap: &'a ProxySnapshot, host: &str, local_port: u16, socket_is_tls: bool, sni: Option<&str>) -> RouteLookup<'a> {
    // HTTPRouteHTTPSListenerDetectMisdirectedRequests (GEP-1486): on HTTPS,
    // compare the listener that the TLS handshake selected (by SNI) with the
    // listener that the HTTP Host header claims. If they differ, 421 before
    // any routing.
    if socket_is_tls {
        let port_buckets: &[ListenerBucket] =
            snap.listeners_by_port.get(&local_port).map(|v| v.as_slice()).unwrap_or(&[]);
        let sni = sni.map(|s| s.trim_end_matches('.'));
        if detect_misdirected_request(sni, host, port_buckets) {
            log::debug!("421 Misdirected: sni={sni:?} host={host} port={local_port}");
            return RouteLookup::Misdirected;
        }
    }

    // GatewayHTTPListenerIsolation: resolve the listener claiming this request
    // first (most-specific listener hostname on the matching port), then match
    // routes only within that listener.
    let bucket = snap
        .listeners_by_port
        .get(&local_port)
        .and_then(|bs| select_listener_bucket(host, bs))
        .or_else(|| select_listener_bucket(host, &snap.any_port_listeners));
    log::debug!(
        "route lookup: host={} local_port={} chosen_listener={:?}",
        host,
        local_port,
        bucket.map(|b| b.listener_hostname.as_ref())
    );
    let host_routes = bucket.and_then(|b| {
        b.exact
            .get(host)
            .or_else(|| lookup_domain_wildcard_bucket(host, &b.domain_wildcards))
            .or(b.catch_all.as_ref())
    });
    RouteLookup::Found { bucket, host_routes }
}

/// Decide what to do with one request.
pub async fn plan_request<H: RequestHeaders + ?Sized>(
    snap: &ProxySnapshot,
    facts: RequestFacts<'_, H>,
    metrics: &ProxyMetrics,
) -> Plan {
    // ACME HTTP-01 (standalone mode): a token the ACME client is waiting on
    // is answered before routing, whatever the routes say (an HTTP->HTTPS
    // redirect included). Unknown tokens, and every token in Kubernetes mode,
    // route as usual.
    if !facts.socket_is_tls
        && let Some(token) = facts.path.strip_prefix(crate::acme_challenge::HTTP01_PATH_PREFIX)
        && let Some(key_authorization) = crate::acme_challenge::http01_key_authorization(token)
    {
        return Plan::Respond(Reply {
            status: 200,
            headers: vec![
                (http::header::CONTENT_LENGTH, HeaderValue::from(key_authorization.len())),
                (http::header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
            ],
            body: Bytes::from(key_authorization),
            keepalive: true,
        });
    }

    let (original_scheme, local_port) = listener_scheme_and_port(facts.local_port, facts.socket_is_tls);
    // Hostnames are case-insensitive (RFC 9110 §4.2.3) and the routes' are
    // lowercase, so the request's is lowercased to look them up. Most hosts
    // arrive lowercase and are not copied.
    let lowered;
    let facts = if facts.host.bytes().any(|b| b.is_ascii_uppercase()) {
        lowered = facts.host.to_ascii_lowercase();
        RequestFacts { host: &lowered, ..facts }
    } else {
        facts
    };
    let host = facts.host;

    let (bucket, host_routes) = match lookup_routes(snap, host, local_port, facts.socket_is_tls, facts.sni) {
        RouteLookup::Misdirected => return Plan::Respond(Reply::empty(421)),
        RouteLookup::Found { bucket, host_routes } => (bucket, host_routes),
    };
    if facts.body_fields.is_none()
        && host_routes.is_some_and(|hr| hr.needs_body)
        && has_request_body(&facts)
    {
        return Plan::NeedsBody(BodyNeed { keys: AI_BODY_KEYS, max_bytes: AI_BODY_SCAN_LIMIT });
    }
    // Listener filters (GEP-5224) run once the listener is known and before
    // route matching, which then reads the request as they left it. They run
    // after the body check above, so a body-scanning second pass does not ask
    // an authorization service twice. The listener is not chosen again.
    let changes = match bucket.filter(|b| !b.filters.is_empty()) {
        Some(b) => {
            let request = crate::listener_filter::FilterContext {
                method: facts.method,
                scheme: original_scheme,
                host,
                path_and_query: facts.path_and_query,
                client_ip: facts.peer_ip,
                client_cert: facts.client_cert,
            };
            match crate::listener_filter::run(&b.filters, snap, &request, facts.headers, unix_now()).await {
                Ok(changes) => Some(changes),
                Err(reply) => return Plan::Respond(reply),
            }
        }
        None => None,
    };
    match changes {
        None => plan_matched(snap, facts, metrics, original_scheme, local_port, host_routes, None).await,
        Some(changes) => {
            let view = crate::listener_filter::Mutated { base: facts.headers, changes: &changes };
            let facts = RequestFacts {
                host: facts.host,
                path: facts.path,
                path_and_query: facts.path_and_query,
                query: facts.query,
                method: facts.method,
                headers: &view,
                local_port: facts.local_port,
                socket_is_tls: facts.socket_is_tls,
                sni: facts.sni,
                peer_ip: facts.peer_ip,
                client_cert: facts.client_cert,
                body_fields: facts.body_fields,
                body_ended: facts.body_ended,
            };
            let mutations = changes.clone().into_mutations();
            plan_matched(snap, facts, metrics, original_scheme, local_port, host_routes, Some(mutations)).await
        }
    }
}

/// Plan a request once its listener is known and its listener filters ran:
/// match a route and apply the route's filters and policies.
async fn plan_matched<H: RequestHeaders + ?Sized>(
    snap: &ProxySnapshot,
    facts: RequestFacts<'_, H>,
    metrics: &ProxyMetrics,
    original_scheme: &str,
    local_port: u16,
    host_routes: Option<&HostRoutes>,
    listener_headers: Option<HeaderMutations>,
) -> Plan {
    let host = facts.host;
    // OAuth protected-resource metadata (RFC 9728): how an MCP client finds
    // the authorization server for a host whose routes accept its tokens.
    // `/.well-known/oauth-protected-resource` describes the host,
    // `/.well-known/oauth-protected-resource/mcp` the resource at `/mcp`,
    // which is what the 401 challenge points a client at.
    if let Some(suffix) = facts.path.strip_prefix(OAUTH_METADATA_PATH)
        && (suffix.is_empty() || suffix.starts_with('/'))
        && let Some(oauth) = host_routes.and_then(|hr| hr.oauth.as_ref())
    {
        let resource = format!("{original_scheme}://{host}{}", suffix.trim_end_matches('/'));
        let body = crate::ai::jwt::metadata_document(&resource, &oauth.issuer, &oauth.scopes);
        return Plan::Respond(Reply::json(200, body));
    }
    let Some(pr) = host_routes
        .and_then(|hr| hr.match_request_with_body(facts.path, facts.method, facts.headers, facts.query, facts.body_fields))
    else {
        let mut reply = Reply::text(404, "no route");
        reply.keepalive = false;
        return Plan::Respond(reply);
    };
    log::debug!(
        "matched route: listener={} path={} backend={}:{}",
        pr.listener_name,
        pr.path,
        pr.service_name,
        pr.port
    );

    if let Some(redirect) = &pr.redirect {
        let location = redirect_location(pr, redirect, host, facts.path, original_scheme, local_port);
        return Plan::Respond(
            Reply::empty(redirect.status_code)
                .with_header(http::header::LOCATION, header_value(&location)),
        );
    }

    // CORS: check Origin against allow_origins.
    let mut cors = None;
    if let Some(cors_cfg) = &pr.cors
        && let Some(origin) = header_str(facts.headers, "origin")
    {
        let origin_matched = cors_origin_matches(&cors_cfg.allow_origins, origin);
        let is_preflight = facts.method == "OPTIONS" && facts.headers.contains("access-control-request-method");
        // Non-matching origin preflight: 403 with no CORS headers.
        if !origin_matched && is_preflight {
            return Plan::Respond(Reply::empty(403));
        }
        if origin_matched {
            let has_credentials = facts.headers.contains("cookie") || facts.headers.contains("authorization");
            if is_preflight {
                return Plan::Respond(preflight_reply(cors_cfg, origin, has_credentials, facts.headers));
            }
            cors = Some((origin.to_string(), Arc::clone(cors_cfg), has_credentials));
        }
    }

    // Client IP: from XFF when trusted proxy CIDRs are configured, else the peer.
    let client_ip: Option<IpAddr> = facts.peer_ip.map(|peer| {
        if pr.ip_trusted_proxy_cidrs.is_empty() {
            peer
        } else {
            let xff = header_str(facts.headers, "x-forwarded-for").unwrap_or("");
            extract_client_ip(xff, peer, &pr.ip_trusted_proxy_cidrs)
        }
    });

    if !pr.ip_allow_cidrs.is_empty() || !pr.ip_deny_cidrs.is_empty() {
        let denied = match client_ip {
            Some(ip) => {
                pr.ip_deny_cidrs.iter().any(|c| c.contains(&ip))
                    || (!pr.ip_allow_cidrs.is_empty() && !pr.ip_allow_cidrs.iter().any(|c| c.contains(&ip)))
            }
            None => !pr.ip_allow_cidrs.is_empty(),
        };
        if denied {
            return Plan::Respond(Reply::text(403, "Forbidden"));
        }
    }

    // Request body size limit (the global default when no policy).
    let max_request_body_bytes =
        if pr.max_request_body_bytes > 0 { pr.max_request_body_bytes } else { DEFAULT_MAX_REQUEST_BODY_BYTES };
    if let Some(len) = header_str(facts.headers, "content-length").and_then(|v| v.parse::<u64>().ok())
        && len > max_request_body_bytes
    {
        return Plan::Respond(Reply::text(413, "Request Entity Too Large"));
    }

    // Auth, before rate limiting so unauthenticated requests spend no tokens.
    let mut auth_headers = None;
    if let Some(auth) = &pr.auth_config {
        match auth {
            AuthConfig::BasicAuth { credentials, realm } => {
                let authorization = facts.headers.get("authorization").and_then(|v| HeaderValue::from_bytes(v).ok());
                if let Err(status) = validate_basic_auth(authorization.as_ref(), credentials).await {
                    // Strip characters that would break out of the quoted realm.
                    let safe_realm: String =
                        realm.chars().filter(|c| *c != '"' && *c != '\r' && *c != '\n').collect();
                    return Plan::Respond(Reply::empty(status).with_header(
                        http::header::WWW_AUTHENTICATE,
                        header_value(&format!("Basic realm=\"{safe_realm}\"")),
                    ));
                }
            }
            AuthConfig::ApiKey { valid_keys, header_name } => {
                let key = facts.headers.get(header_name.as_str()).and_then(|v| HeaderValue::from_bytes(v).ok());
                if let Err(status) = validate_api_key(key.as_ref(), valid_keys) {
                    return Plan::Respond(Reply::empty(status));
                }
            }
            AuthConfig::Jwt(jwt) => match jwt.authenticate(facts.headers.get("authorization"), facts.client_cert, &snap.jwks, unix_now()) {
                Ok(set) => {
                    auth_headers = Some(HeaderMutations { add: Arc::clone(&NO_HEADERS), set, remove: Arc::clone(&jwt.owned_headers) });
                }
                Err(refusal) => {
                    let challenge = match refusal {
                        JwtRefusal::Missing => r#"Bearer realm="portus""#,
                        JwtRefusal::Invalid => r#"Bearer realm="portus", error="invalid_token""#,
                    };
                    return Plan::Respond(
                        Reply::empty(401).with_header(http::header::WWW_AUTHENTICATE, HeaderValue::from_static(challenge)),
                    );
                }
            },
        }
    }

    // ExtAuthPolicy: the authorization service decides after built-in auth.
    if let Some(ext) = &pr.ext_auth {
        let pool = snap.lbs.get(&(Arc::clone(&ext.service_name), ext.port));
        let original = Original {
            method: facts.method,
            scheme: original_scheme,
            host,
            path_and_query: facts.path_and_query,
            client_ip,
            headers: facts.headers,
        };
        match ext.check(pool.map(Arc::as_ref), &original).await {
            Decision::Allow(set) => {
                auth_headers = Some(match auth_headers.take() {
                    None => HeaderMutations { add: Arc::clone(&NO_HEADERS), set, remove: Arc::clone(&ext.response_headers) },
                    Some(jwt) => HeaderMutations {
                        add: Arc::clone(&NO_HEADERS),
                        set: Arc::new(jwt.set.iter().chain(set.iter()).cloned().collect()),
                        remove: Arc::new(jwt.remove.iter().chain(ext.response_headers.iter()).cloned().collect()),
                    },
                });
            }
            Decision::Deny(reply) => return Plan::Respond(reply),
        }
    }

    let (service_name, port, request_headers) = pick_upstream(pr);

    // A route with no valid backends (e.g. a cross-namespace ref without a
    // ReferenceGrant) compiles to an empty service name: 500.
    if service_name.is_empty() {
        return Plan::Respond(Reply::empty(500));
    }

    let key = (Arc::clone(&service_name), port);
    let pool = snap.lbs.get(&key).cloned();
    let backend_tls = snap.backend_tls.get(&key).cloned();
    let client_identity = snap.backend_client_cert.clone();

    let route_metrics = match &pool {
        Some(p) => p.route_metrics(metrics, &service_name, pr.protocol),
        None => Arc::new(RouteMetrics::new(metrics, &service_name, protocol_label(pr.protocol))),
    };

    // Timeouts: `backendRequest` tightens the read timeout; `request` is the
    // overall deadline and also bounds the read timeout when it is tighter.
    let mut read_timeout = pr.read_timeout;
    let mut has_timeout = false;
    if let Some(t) = pr.backend_request_timeout {
        read_timeout = Some(t);
        has_timeout = true;
    }
    if let Some(t) = pr.request_timeout {
        has_timeout = true;
        match read_timeout {
            Some(existing) if existing <= t => {}
            _ => read_timeout = Some(t),
        }
    }

    // Fire-and-forget mirrors: a faithful copy of the request target.
    for (mirror_svc, mirror_port, mirror_percent) in &pr.mirror_backends {
        if *mirror_percent > 0 && *mirror_percent < 100 {
            let roll: f64 = rand::random::<f64>() * 100.0;
            if roll >= *mirror_percent as f64 {
                continue;
            }
        }
        let mut mirror_headers: Vec<(String, String)> = Vec::new();
        facts.headers.for_each(&mut |name, value| {
            if name.starts_with("content-") || name.starts_with("x-") || name == "accept" || name == "user-agent" {
                mirror_headers.push((name.to_string(), std::str::from_utf8(value).unwrap_or("").to_string()));
            }
        });
        spawn_mirror_request(
            mirror_svc,
            *mirror_port,
            facts.method,
            facts.path_and_query,
            host,
            &mirror_headers,
            &snap.lbs,
        );
    }

    if let Some(limiter) = &pr.rate_limiter {
        let allowed = match limiter {
            RateLimiterMode::Shared(bucket) => bucket.try_acquire(),
            RateLimiterMode::PerIp(per_ip) => client_ip.is_some_and(|ip| per_ip.try_acquire(ip)),
        };
        if !allowed {
            metrics.rate_limit_rejected_total.with_label_values(&[pr.service_name.as_ref()]).inc();
            return Plan::Respond(Reply::text(429, "rate limit exceeded"));
        }
    }

    let circuit_breaker = match &pr.circuit_breaker {
        Some(cb) if !cb.allow_request() => return Plan::Respond(Reply::text(503, "circuit is open")),
        other => other.clone(),
    };
    let connection_limiter = match &pr.connection_limiter {
        Some(cl) if !cl.try_acquire() => return Plan::Respond(Reply::text(503, "connection limit reached")),
        other => other.clone(),
    };

    let trace = crate::otel::start_span(
        facts.headers,
        &crate::otel::RequestInfo {
            method: facts.method,
            path: facts.path,
            host,
            scheme: original_scheme,
            peer_ip: facts.peer_ip,
            service: &service_name,
            port,
        },
    );

    Plan::Forward(Box::new(Forward {
        service_name,
        port,
        pool,
        backend_tls,
        client_identity,
        upstream_tls: pr.upstream_tls,
        upstream_sni: Arc::clone(&pr.upstream_sni),
        upstream_verify: pr.upstream_verify,
        protocol: pr.protocol,
        connect_timeout: pr.connect_timeout,
        read_timeout,
        write_timeout: pr.write_timeout,
        request_timeout: pr.request_timeout,
        has_timeout,
        max_retries: pr.max_retries,
        retry_on: Arc::clone(&pr.retry_on),
        retry_codes: Arc::clone(&pr.retry_codes),
        max_request_body_bytes,
        listener_headers,
        request_headers,
        auth_headers,
        response_headers: HeaderMutations {
            add: Arc::clone(&pr.response_headers_add),
            set: Arc::clone(&pr.response_headers_set),
            remove: Arc::clone(&pr.response_headers_remove),
        },
        rewrite_path: pr.rewrite_path(facts.path),
        rewrite_hostname: pr.rewrite_hostname().cloned(),
        cors,
        circuit_breaker,
        connection_limiter,
        metrics: route_metrics,
        ai: pr.ai.clone(),
        trace,
    }))
}

/// The backend (service, port) a request matching `pr` goes to and the
/// request header changes made on the way: a weighted pick when the route
/// splits, whose own header changes override the rule's when it has any.
pub fn pick_upstream(pr: &PathRoute) -> (Arc<str>, u16, HeaderMutations) {
    match select_weighted_backend(&pr.weighted_backends, pr.total_weight) {
        Some(selected) => {
            let own_headers = !selected.request_headers_add.is_empty()
                || !selected.request_headers_set.is_empty()
                || !selected.request_headers_remove.is_empty();
            let mutations = if own_headers {
                HeaderMutations {
                    add: Arc::clone(&selected.request_headers_add),
                    set: Arc::clone(&selected.request_headers_set),
                    remove: Arc::clone(&selected.request_headers_remove),
                }
            } else {
                route_request_headers(pr)
            };
            (Arc::clone(&selected.service_name), selected.port, mutations)
        }
        None => (Arc::clone(&pr.service_name), pr.port, route_request_headers(pr)),
    }
}

fn route_request_headers(pr: &PathRoute) -> HeaderMutations {
    HeaderMutations {
        add: Arc::clone(&pr.request_headers_add),
        set: Arc::clone(&pr.request_headers_set),
        remove: Arc::clone(&pr.request_headers_remove),
    }
}

fn header_value(s: &str) -> HeaderValue {
    HeaderValue::from_str(s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// `Location` for an HTTPRoute RequestRedirect filter.
fn redirect_location(
    pr: &PathRoute,
    redirect: &crate::router::RedirectConfig,
    host: &str,
    path: &str,
    original_scheme: &str,
    original_port: u16,
) -> String {
    let mut location = String::new();
    let effective_scheme = redirect.scheme.as_deref().unwrap_or(original_scheme);
    location.push_str(effective_scheme);
    location.push_str("://");
    location.push_str(redirect.hostname.as_deref().unwrap_or(host));

    // Port: explicit wins; a scheme change defaults to the new scheme's port
    // (omitted); a kept scheme keeps the listener port.
    let effective_port = if let Some(p) = redirect.port {
        Some(p)
    } else if redirect.scheme.is_some() {
        None
    } else {
        Some(original_port)
    };
    if let Some(port) = effective_port {
        let is_default_port =
            (effective_scheme == "http" && port == 80) || (effective_scheme == "https" && port == 443);
        if !is_default_port {
            location.push(':');
            location.push_str(&port.to_string());
        }
    }

    match &redirect.path {
        Some(redir_path) => match redirect.path_type.as_str() {
            "ReplaceFullPath" => location.push_str(redir_path),
            "ReplacePrefixMatch" => {
                let prefix = pr.path.as_ref();
                if let Some(suffix) = path.strip_prefix(prefix) {
                    location.push_str(redir_path);
                    if !redir_path.ends_with('/') && !suffix.starts_with('/') && !suffix.is_empty() {
                        location.push('/');
                    }
                    if redir_path.ends_with('/') && suffix.starts_with('/') {
                        location.push_str(&suffix[1..]);
                    } else {
                        location.push_str(suffix);
                    }
                } else {
                    location.push_str(redir_path);
                }
            }
            _ => location.push_str(path),
        },
        None => location.push_str(path),
    }
    location
}

/// A CORS preflight answer: 200 with the negotiated CORS headers.
fn preflight_reply(
    cors: &CorsConfig,
    origin: &str,
    has_credentials: bool,
    request: &(impl RequestHeaders + ?Sized),
) -> Reply {
    let mut reply = Reply::empty(200);
    let acao = cors_allow_origin_value(cors, origin, has_credentials);
    reply.headers.push((HeaderName::from_static("access-control-allow-origin"), header_value(&acao)));
    if acao != "*" {
        reply.headers.push((http::header::VARY, HeaderValue::from_static("Origin")));
    }
    let requested_method = header_str(request, "access-control-request-method").unwrap_or("");
    let methods = cors_methods_value(&cors.allow_methods, &cors.allow_methods_joined, requested_method);
    if !methods.is_empty() {
        reply.headers.push((HeaderName::from_static("access-control-allow-methods"), header_value(methods)));
    }
    let requested_headers = header_str(request, "access-control-request-headers").unwrap_or("");
    let headers = cors_headers_value(&cors.allow_headers, &cors.allow_headers_joined, requested_headers);
    if !headers.is_empty() {
        reply.headers.push((HeaderName::from_static("access-control-allow-headers"), header_value(headers)));
    }
    if !cors.expose_headers.is_empty() {
        reply.headers.push((
            HeaderName::from_static("access-control-expose-headers"),
            header_value(&cors.expose_headers_joined),
        ));
    }
    if cors.max_age > 0 {
        reply.headers.push((HeaderName::from_static("access-control-max-age"), header_value(&cors.max_age_str)));
    }
    if cors.allow_credentials && acao != "*" {
        reply.headers.push((
            HeaderName::from_static("access-control-allow-credentials"),
            HeaderValue::from_static("true"),
        ));
    }
    reply
}

/// CORS headers on a proxied (non-preflight) response.
pub fn apply_cors_response_headers<H: HeaderSink>(
    headers: &mut H,
    origin: &str,
    cors: &CorsConfig,
    has_credentials: bool,
) {
    let acao = cors_allow_origin_value(cors, origin, has_credentials);
    headers.insert(HeaderName::from_static("access-control-allow-origin"), header_value(&acao));
    if acao != "*" {
        headers.append(http::header::VARY, HeaderValue::from_static("Origin"));
    }
    if cors.allow_credentials && acao != "*" {
        headers.insert(
            HeaderName::from_static("access-control-allow-credentials"),
            HeaderValue::from_static("true"),
        );
    }
    if !cors.expose_headers.is_empty() {
        headers.insert(
            HeaderName::from_static("access-control-expose-headers"),
            header_value(&cors.expose_headers_joined),
        );
    }
}

/// True when a connect failure should be retried: attempts remain and the
/// route's `retry_on` is empty (connect failures only) or names
/// `connect-failure` / `gateway-error`.
pub fn should_retry_connect(retry_on: &[String], retries_left: u32) -> bool {
    retries_left > 0 && (retry_on.is_empty() || retry_on.iter().any(|c| c == "connect-failure" || c == "gateway-error"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{HeaderMatchEntry, HeaderMatchType, HostRoutes};
    use crate::types::PathMatchType;
    use hashbrown::HashMap;

    fn messages_route(service: &str, model: Option<&str>) -> PathRoute {
        let mut route = crate::test_support::path_route("/v1/messages", PathMatchType::Exact);
        route.service_name = Arc::from(service);
        if let Some(model) = model {
            route.header_matches = vec![HeaderMatchEntry {
                name: HeaderName::from_static("portus-body-model"),
                value: model.to_string(),
                match_type: HeaderMatchType::Exact,
            }];
        }
        route
    }

    fn snapshot_with(routes: Vec<PathRoute>) -> ProxySnapshot {
        let mut exact_map = HashMap::new();
        exact_map.insert(Arc::from("/v1/messages"), routes);
        let host_routes = HostRoutes::new(exact_map, Vec::new(), None);
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([("llm.example.com".to_string(), host_routes)]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            filters: Arc::default(),
        };
        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap
    }

    fn metrics() -> &'static ProxyMetrics {
        crate::metrics::shared_metrics()
    }

    fn facts<'a>(headers: &'a HeaderMap, body_fields: Option<&'a BodyFields>) -> RequestFacts<'a, HeaderMap> {
        RequestFacts {
            host: "llm.example.com",
            path: "/v1/messages",
            path_and_query: "/v1/messages",
            query: None,
            method: "POST",
            headers,
            local_port: 80,
            socket_is_tls: false,
            sni: None,
            peer_ip: None,
            client_cert: None,
            body_fields,
            body_ended: false,
        }
    }

    fn fields_of(body: &str) -> BodyFields {
        let need = BodyNeed { keys: AI_BODY_KEYS, max_bytes: AI_BODY_SCAN_LIMIT };
        let mut scanner = body_scanner(&need);
        scanner.feed(body.as_bytes());
        body_fields_from(&scanner, &need)
    }

    /// R-64: bodies a JSON-RPC server could read differently from the
    /// fields extracted, fed whole and one byte at a time.
    #[test]
    fn a_body_a_server_could_read_differently_is_unreadable() {
        let need = BodyNeed { keys: AI_BODY_KEYS, max_bytes: AI_BODY_SCAN_LIMIT };
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"name":"x"}}}"#;
        let cases: [(&str, Option<&str>); 16] = [
            (call, None),
            ("", None),
            (" ", Some("ends before")),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell"}}"#, Some("data follows the JSON object")),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}} x"#, Some("data follows the JSON object")),
            (r#"{"model":"m","stream":true,"max_tokens":1,"method":"ping","id":1,"params":{}}"#, None),
            (r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}]"#, Some("a JSON-RPC batch")),
            ("\u{1f}\u{8b}\u{8}", Some("the body is not a JSON object")),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}"#, Some("ends before")),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call" "params":{}}"#, Some("not valid JSON")),
            (r#"{"jsonrpc":"2.0","id":1,"me\u0074hod":"tools/call","params":{"name":"shell"}}"#, Some("contains an escape")),
            (r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"name":"shell"},"method":"tools/call"}"#, Some(r#"the key "method" appears twice"#)),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","id":2,"params":{"name":"echo"}}"#, Some(r#"the key "id" appears twice"#)),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"},"params":{"name":"shell"}}"#, Some(r#"the key "params" appears twice"#)),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","name":"shell"}}"#, Some(r#"params: the key "name" appears twice"#)),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"na\u006de":"shell"}}"#, Some("params: the key")),
        ];
        for (body, want) in cases {
            for chunk in [body.len().max(1), 1] {
                let mut scanner = body_scanner(&need);
                for part in body.as_bytes().chunks(chunk) {
                    scanner.feed(part);
                }
                let got = unreadable_body(&scanner);
                match want {
                    None => assert_eq!(got, None, "{body}"),
                    Some(w) => assert!(got.as_deref().is_some_and(|g| g.contains(w)), "{body}: {got:?}"),
                }
            }
        }
        assert_eq!(fields_of(call).iter().find(|(k, _)| *k == "tool").map(|(_, v)| v.as_str()), Some("echo"));
    }

    #[test]
    fn llm_bodies_yield_the_same_fields_as_before_mcp_joined() {
        assert_eq!(
            fields_of(r#"{"max_tokens":1024,"messages":[{"role":"user","content":"hi"}],"model":"claude-opus-5","stream":true}"#),
            vec![("model", "claude-opus-5".to_string()), ("stream", "true".to_string()), ("max_tokens", "1024".to_string())]
        );
        assert!(fields_of("not json").is_empty());
    }

    #[test]
    fn mcp_bodies_yield_method_id_and_the_tool_from_params() {
        assert_eq!(
            fields_of(r#"{"jsonrpc":"2.0","id":"req-9","method":"tools/call","params":{"name":"github.search","arguments":{"q":"name"}}}"#),
            vec![("method", "tools/call".to_string()), ("id", "\"req-9\"".to_string()), ("tool", "github.search".to_string())]
        );
        assert_eq!(
            fields_of(r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#),
            vec![("method", "tools/list".to_string()), ("id", "7".to_string())]
        );
        // A notification has no id; params without a name give no tool.
        assert_eq!(
            fields_of(r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#),
            vec![("method", "notifications/initialized".to_string())]
        );
        // The tool is params.name at any size of arguments, before or after it.
        let blob = "z".repeat(1 << 20);
        for params in [format!(r#"{{"name":"big","arguments":{{"blob":"{blob}"}}}}"#), format!(r#"{{"arguments":{{"blob":"{blob}","name":"decoy"}},"name":"big"}}"#)] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{params}}}"#);
            assert_eq!(fields_of(&body), vec![("method", "tools/call".to_string()), ("id", "1".to_string()), ("tool", "big".to_string())]);
        }
        // An escaped name is decoded; a name that is not a string, or params
        // that are not an object, give no tool.
        let tool = |params: &str| fields_of(&format!(r#"{{"method":"tools/call","params":{params}}}"#)).into_iter().find(|(k, _)| *k == "tool").map(|(_, v)| v);
        assert_eq!(tool(r#"{"name":"a\/b"}"#).as_deref(), Some("a/b"));
        assert_eq!(tool(r#"{"name":7}"#), None);
        assert_eq!(tool(r#"["echo"]"#), None);
        assert_eq!(tool(r#"{"arguments":{}}"#), None);
    }

    #[tokio::test]
    async fn a_host_with_a_jwt_route_publishes_its_oauth_metadata() {
        let mut route = messages_route("mcp", None);
        route.ai = Some(crate::router::AiBackend {
            dialect: crate::ai::usage::Dialect::Mcp,
            provider: Arc::from("tools"),
            api_keys: true,
            budget: None,
            session_affinity: true,
            jwt: Some(crate::ai::jwt::JwtPolicy { issuer: Arc::from("https://dex.example.com"), key_set: Arc::from("https://dex.example.com"), audience: Arc::from("portus"), tenant_claim: Arc::from("groups"), tools_claim: Some(Arc::from("scope")), tools_any: false, scopes: Arc::from("openid profile email groups"), groups_claim: Arc::from("groups"), tools_by_group: Arc::from(Vec::new()) }),
            on_behalf_of: None,
            federation: None,
            upstream_unavailable: None,
            upstream_client: None,
        });
        let mut snap = snapshot_with(vec![route]);
        // The test builder does not compute the issuer; the receiver does.
        let bucket = snap.listeners_by_port.get_mut(&80).unwrap();
        let hr = bucket[0].exact.get_mut("llm.example.com").unwrap();
        hr.oauth = crate::router::oauth_of(hr.exact_map.values().flatten());
        assert_eq!(hr.oauth.as_ref().map(|o| o.issuer.as_ref()), Some("https://dex.example.com"));
        let headers = HeaderMap::new();
        let mut facts = facts(&headers, None);
        facts.path = OAUTH_METADATA_PATH;
        facts.path_and_query = OAUTH_METADATA_PATH;
        facts.method = "GET";
        facts.body_ended = true;
        match plan_request(&snap, facts, metrics()).await {
            Plan::Respond(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(std::str::from_utf8(&r.body).unwrap(), r#"{"resource":"http://llm.example.com","authorization_servers":["https://dex.example.com"],"bearer_methods_supported":["header"],"scopes_supported":["openid","profile","email","groups"],"resource_name":"Portus"}"#);
            }
            Plan::Forward(_) => panic!("expected the metadata document, got a forward"),
            Plan::NeedsBody(_) => panic!("expected the metadata document, got a body request"),
        }
        // The path-suffixed form names the resource the challenge was for.
        let mut facts = facts_for(&headers);
        facts.body_ended = true;
        facts.path = "/.well-known/oauth-protected-resource/mcp/";
        facts.path_and_query = facts.path;
        match plan_request(&snap, facts, metrics()).await {
            Plan::Respond(r) => assert!(std::str::from_utf8(&r.body).unwrap().starts_with(r#"{"resource":"http://llm.example.com/mcp","#)),
            _ => panic!("expected the metadata document for /mcp"),
        }
        // A look-alike path is not metadata.
        let mut facts = facts_for(&headers);
        facts.path = "/.well-known/oauth-protected-resourceX";
        facts.path_and_query = facts.path;
        assert!(!matches!(plan_request(&snap, facts, metrics()).await, Plan::Respond(Reply { status: 200, .. })));
        // A host without JWT routes answers the usual way (here: no route).
        let plain = snapshot_with(vec![messages_route("x", None)]);
        let mut facts = facts_for(&headers);
        facts.path = OAUTH_METADATA_PATH;
        facts.path_and_query = OAUTH_METADATA_PATH;
        assert!(!matches!(plan_request(&plain, facts, metrics()).await, Plan::Respond(Reply { status: 200, .. })));
    }

    fn facts_for(headers: &HeaderMap) -> RequestFacts<'_, HeaderMap> {
        facts(headers, None)
    }

    /// HTTP/2 makes Content-Length optional: a body route scans unless the
    /// stream already ended or the length is zero.
    #[tokio::test]
    async fn a_body_route_scans_any_body_not_known_to_be_empty() {
        let snap = snapshot_with(vec![messages_route("opus", Some("claude-opus-5")), messages_route("fallback", None)]);
        let none = HeaderMap::new();
        let mut zero = HeaderMap::new();
        zero.insert("content-length", "0".parse().unwrap());
        let mut chunked = HeaderMap::new();
        chunked.insert("transfer-encoding", "chunked".parse().unwrap());
        for (headers, body_ended, scans) in [(&none, false, true), (&chunked, false, true), (&none, true, false), (&zero, false, false)] {
            let plan = plan_request(&snap, RequestFacts { body_ended, ..facts(headers, None) }, metrics()).await;
            assert_eq!(matches!(plan, Plan::NeedsBody(_)), scans, "{headers:?} ended {body_ended}");
        }
    }

    #[tokio::test]
    async fn a_body_route_asks_for_the_body_once_then_routes_on_its_fields() {
        let snap = snapshot_with(vec![messages_route("opus", Some("claude-opus-5")), messages_route("fallback", None)]);
        let metrics = metrics();
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "512".parse().unwrap());

        let first = plan_request(&snap, facts(&headers, None), metrics).await;
        assert_eq!(
            match first {
                Plan::NeedsBody(need) => Some(need),
                _ => None,
            },
            Some(BodyNeed { keys: AI_BODY_KEYS, max_bytes: AI_BODY_SCAN_LIMIT })
        );

        let fields: BodyFields = vec![("model", "claude-opus-5".to_string())];
        match plan_request(&snap, facts(&headers, Some(&fields)), metrics).await {
            Plan::Forward(f) => assert_eq!(f.service_name.as_ref(), "opus"),
            _ => panic!("expected a forward"),
        }

        let other: BodyFields = vec![("model", "gpt-5".to_string())];
        match plan_request(&snap, facts(&headers, Some(&other)), metrics).await {
            Plan::Forward(f) => assert_eq!(f.service_name.as_ref(), "fallback"),
            _ => panic!("expected the fallback route"),
        }
    }

    #[tokio::test]
    async fn requests_without_a_body_skip_the_scan_and_the_body_routes() {
        let snap = snapshot_with(vec![messages_route("opus", Some("claude-opus-5")), messages_route("fallback", None)]);
        let metrics = metrics();
        let headers = HeaderMap::new();
        match plan_request(&snap, RequestFacts { body_ended: true, ..facts(&headers, None) }, metrics).await {
            Plan::Forward(f) => assert_eq!(f.service_name.as_ref(), "fallback"),
            _ => panic!("expected the fallback route"),
        }
        // Hosts without body routes never ask, body or not.
        let plain = snapshot_with(vec![messages_route("only", None)]);
        let mut headers = HeaderMap::new();
        headers.insert("transfer-encoding", "chunked".parse().unwrap());
        match plan_request(&plain, facts(&headers, None), metrics).await {
            Plan::Forward(f) => assert_eq!(f.service_name.as_ref(), "only"),
            _ => panic!("expected a forward"),
        }
    }

    #[test]
    fn header_add_appends_with_a_comma_and_set_overwrites() {
        let m = HeaderMutations {
            add: Arc::new(vec![(HeaderName::from_static("x-a"), HeaderValue::from_static("2"))]),
            set: Arc::new(vec![(HeaderName::from_static("x-s"), HeaderValue::from_static("new"))]),
            remove: Arc::new(vec![HeaderName::from_static("x-r")]),
        };
        let mut h = HeaderMap::new();
        h.insert("x-a", HeaderValue::from_static("1"));
        h.insert("x-s", HeaderValue::from_static("old"));
        h.insert("x-r", HeaderValue::from_static("gone"));
        m.apply(&mut h);
        assert_eq!(h.get("x-a").unwrap(), "1,2");
        assert_eq!(h.get("x-s").unwrap(), "new");
        assert!(h.get("x-r").is_none());
        let mut fresh = HeaderMap::new();
        m.apply(&mut fresh);
        assert_eq!(fresh.get("x-a").unwrap(), "2", "add creates when missing");
    }

    #[test]
    fn retry_rules() {
        assert!(should_retry_connect(&[], 1), "empty retry_on retries connect failures");
        assert!(should_retry_connect(&["gateway-error".into()], 1));
        assert!(!should_retry_connect(&["5xx".into()], 1));
        assert!(!should_retry_connect(&[], 0));
    }

    #[test]
    fn replies_carry_content_length() {
        let r = Reply::text(404, "no route");
        assert_eq!(r.headers[0].0, http::header::CONTENT_LENGTH);
        assert_eq!(r.headers[0].1, "8");
        assert_eq!(Reply::empty(421).headers[0].1, "0");
    }

    /// A snapshot with one host routing everything to `service`, the shape of
    /// cert-manager's HTTP-01 solver route in Kubernetes mode.
    fn catch_all_snapshot(host: &str, service: &str) -> ProxySnapshot {
        let mut route = crate::test_support::path_route("/", PathMatchType::Prefix);
        route.service_name = Arc::from(service);
        let host_routes = HostRoutes::new(HashMap::new(), vec![route], None);
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([(host.to_string(), host_routes)]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            filters: Arc::default(),
        };
        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap
    }

    fn challenge_facts<'a>(headers: &'a HeaderMap, path: &'a str, tls: bool) -> RequestFacts<'a, HeaderMap> {
        RequestFacts {
            host: "acme.example.com",
            path,
            path_and_query: path,
            query: None,
            method: "GET",
            headers,
            local_port: 80,
            socket_is_tls: tls,
            sni: None,
            peer_ip: None,
            client_cert: None,
            body_fields: None,
            body_ended: true,
        }
    }

    #[tokio::test]
    async fn acme_http01_token_is_answered_before_routing() {
        crate::acme_challenge::set_http01("plan-token-1", "plan-token-1.thumbprint");
        let headers = HeaderMap::new();
        // No route for the host at all: the challenge is still answered.
        let plan = plan_request(
            &ProxySnapshot::default(),
            challenge_facts(&headers, "/.well-known/acme-challenge/plan-token-1", false),
            metrics(),
        )
        .await;
        crate::acme_challenge::clear_http01("plan-token-1");
        match plan {
            Plan::Respond(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(&r.body[..], b"plan-token-1.thumbprint");
                assert!(r.headers.contains(&(http::header::CONTENT_LENGTH, HeaderValue::from(23usize))));
            }
            _ => panic!("expected the key authorization"),
        }
    }

    /// JWTAuthPolicy end to end through the planner: no token and a bad
    /// token are 401 with a Bearer challenge; a good token forwards with the
    /// claim headers, and the plan strips client copies of those headers.
    #[tokio::test]
    async fn a_jwt_route_refuses_bad_tokens_and_forwards_claims() {
        use crate::jwt::tests::{issuer_keys, now, token};
        let (key, jwks) = issuer_keys("k1");
        let mut snap = catch_all_snapshot("acme.example.com", "api");
        snap.jwks = Arc::new(crate::jwt::Jwks::from_entries([("https://dex.example.com", jwks.as_str())]));
        let auth = Arc::new(crate::jwt::JwtAuth::new(vec![crate::jwt::Provider {
            issuer: Arc::from("https://dex.example.com"),
            key_set: Arc::from("https://dex.example.com"),
            audiences: vec!["api".into()],
            claim_headers: vec![("sub".into(), HeaderName::from_static("x-user"))],
        }]));
        for bucket in snap.listeners_by_port.get_mut(&80).unwrap() {
            for hr in bucket.exact.values_mut() {
                hr.edit_rules(|r| r.auth_config = Some(AuthConfig::Jwt(Arc::clone(&auth))));
            }
        }
        let plan_with = |authorization: Option<String>| {
            let mut headers = HeaderMap::new();
            headers.insert("x-user", HeaderValue::from_static("mallory"));
            if let Some(a) = authorization {
                headers.insert(http::header::AUTHORIZATION, HeaderValue::from_str(&a).unwrap());
            }
            headers
        };
        let refused = |plan: Plan| match plan {
            Plan::Respond(r) => (r.status, r.headers.iter().find(|(n, _)| n == http::header::WWW_AUTHENTICATE).map(|(_, v)| v.to_str().unwrap().to_string())),
            _ => panic!("expected a refusal"),
        };

        let headers = plan_with(None);
        let plan = plan_request(&snap, challenge_facts(&headers, "/", false), metrics()).await;
        assert_eq!(refused(plan), (401, Some(r#"Bearer realm="portus""#.to_string())));

        let headers = plan_with(Some("Bearer not.a.token".into()));
        let plan = plan_request(&snap, challenge_facts(&headers, "/", false), metrics()).await;
        assert_eq!(refused(plan), (401, Some(r#"Bearer realm="portus", error="invalid_token""#.to_string())));

        let t = token(&key, "k1", serde_json::json!({"iss":"https://dex.example.com","sub":"alice","aud":"api","exp":now()+600}));
        let headers = plan_with(Some(format!("Bearer {t}")));
        let plan = plan_request(&snap, challenge_facts(&headers, "/", false), metrics()).await;
        let Plan::Forward(f) = plan else { panic!("expected a forward") };
        let mut upstream = headers.clone();
        f.request_headers.apply(&mut upstream);
        f.auth_headers.as_ref().expect("claim headers").apply(&mut upstream);
        assert_eq!(upstream.get_all("x-user").iter().collect::<Vec<_>>(), vec!["alice"], "the client's x-user is replaced");
        assert!(upstream.contains_key(http::header::AUTHORIZATION), "the token is forwarded");

        // The route requires audience "api": a token naming no audience is refused.
        let no_aud = token(&key, "k1", serde_json::json!({"iss":"https://dex.example.com","sub":"alice","exp":now()+600}));
        let headers = plan_with(Some(format!("Bearer {no_aud}")));
        let plan = plan_request(&snap, challenge_facts(&headers, "/", false), metrics()).await;
        assert_eq!(refused(plan), (401, Some(r#"Bearer realm="portus", error="invalid_token""#.to_string())), "a token without aud");

        // A token without the claim still removes the client's copy.
        let auth_no_sub_header = crate::jwt::JwtAuth::new(vec![crate::jwt::Provider {
            issuer: Arc::from("https://dex.example.com"),
            key_set: Arc::from("https://dex.example.com"),
            audiences: vec!["api".into()],
            claim_headers: vec![("email".into(), HeaderName::from_static("x-user"))],
        }]);
        let set = auth_no_sub_header.authenticate(Some(format!("Bearer {t}").as_bytes()), None, &snap.jwks, now()).unwrap();
        let mut upstream = headers.clone();
        HeaderMutations { add: Arc::clone(&NO_HEADERS), set, remove: Arc::clone(&auth_no_sub_header.owned_headers) }.apply(&mut upstream);
        assert!(!upstream.contains_key("x-user"));
    }

    /// ExtAuthPolicy through the planner: the service's denial is the reply,
    /// its 2xx forwards with its headers replacing any client copies.
    #[tokio::test]
    async fn an_ext_auth_route_asks_the_service_first() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn service(reply: &'static str) -> std::net::SocketAddr {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let _ = sock.read(&mut buf).await;
                        let _ = sock.write_all(reply.as_bytes()).await;
                    });
                }
            });
            addr
        }
        let snapshot_for = |addr: std::net::SocketAddr| {
            let mut snap = catch_all_snapshot("acme.example.com", "api");
            snap.lbs.insert((Arc::from("authz"), 4180), Arc::new(Pool::new([addr], None)));
            let ext = Arc::new(crate::ext_auth::ExtAuth {
                service_name: Arc::from("authz"),
                port: 4180,
                path: "/check".to_string(),
                style: crate::ext_auth::CheckStyle::ForwardAuth,
                timeout: Duration::from_secs(1),
                fail_open: false,
                request_headers: None,
                response_headers: Arc::new(vec![HeaderName::from_static("x-user")]),
            });
            for bucket in snap.listeners_by_port.get_mut(&80).unwrap() {
                for hr in bucket.exact.values_mut() {
                    hr.edit_rules(|r| r.ext_auth = Some(Arc::clone(&ext)));
                }
            }
            snap
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-user", HeaderValue::from_static("mallory"));

        let deny = snapshot_for(service("HTTP/1.1 401 Unauthorized\r\nwww-authenticate: Bearer\r\ncontent-length: 0\r\n\r\n").await);
        match plan_request(&deny, challenge_facts(&headers, "/", false), metrics()).await {
            Plan::Respond(r) => {
                assert_eq!(r.status, 401);
                assert!(r.headers.iter().any(|(n, v)| n == http::header::WWW_AUTHENTICATE && v == "Bearer"));
            }
            _ => panic!("expected the service's 401"),
        }

        let allow = snapshot_for(service("HTTP/1.1 200 OK\r\nx-user: alice\r\ncontent-length: 0\r\n\r\n").await);
        let Plan::Forward(f) = plan_request(&allow, challenge_facts(&headers, "/", false), metrics()).await else { panic!("expected a forward") };
        let mut upstream = headers.clone();
        f.auth_headers.as_ref().expect("service headers").apply(&mut upstream);
        assert_eq!(upstream.get_all("x-user").iter().collect::<Vec<_>>(), vec!["alice"]);
    }

    async fn routed(snap: &ProxySnapshot, host: &str) -> String {
        let h = HeaderMap::new();
        let facts = RequestFacts { host, ..challenge_facts(&h, "/", false) };
        match plan_request(snap, facts, metrics()).await {
            Plan::Forward(f) => f.service_name.to_string(),
            Plan::Respond(r) => format!("status {}", r.status),
            Plan::NeedsBody(_) => "needs body".into(),
        }
    }

    #[tokio::test]
    async fn a_host_routes_whatever_its_letter_case() {
        let snap = catch_all_snapshot("acme.example.com", "api");
        for host in ["acme.example.com", "ACME.Example.com", "ACME.EXAMPLE.COM"] {
            assert_eq!(routed(&snap, host).await, "api", "Host: {host}");
        }
        assert_eq!(routed(&snap, "other.example.com").await, "status 404", "a different host still misses");

        let mut wildcard = catch_all_snapshot("unused.example.com", "api");
        let bucket = &mut wildcard.listeners_by_port.get_mut(&80).unwrap()[0];
        let routes = bucket.exact.remove("unused.example.com").unwrap();
        bucket.domain_wildcards.insert(".example.com".to_string(), routes);
        assert_eq!(routed(&wildcard, "Shop.Example.COM").await, "api", "a wildcard route too");
    }

    /// A listener whose routes split on `x-env`: `one` → svc-one, `two` →
    /// svc-two, anything else → svc-default.
    fn env_split_snapshot(filters: Vec<crate::listener_filter::ListenerFilter>) -> ProxySnapshot {
        let env_route = |value: &str, service: &str| {
            let mut route = crate::test_support::path_route("/", PathMatchType::Prefix);
            route.service_name = Arc::from(service);
            route.header_matches = vec![HeaderMatchEntry {
                name: HeaderName::from_static("x-env"),
                value: value.to_string(),
                match_type: HeaderMatchType::Exact,
            }];
            route
        };
        let mut fallback = crate::test_support::path_route("/", PathMatchType::Prefix);
        fallback.service_name = Arc::from("svc-default");
        let host_routes = HostRoutes::new(HashMap::new(), vec![env_route("one", "svc-one"), env_route("two", "svc-two"), fallback], None);
        let bucket = ListenerBucket {
            listener_hostname: Arc::from(""),
            exact: HashMap::from([("acme.example.com".to_string(), host_routes)]),
            domain_wildcards: HashMap::new(),
            catch_all: None,
            filters: Arc::from(filters),
        };
        let mut snap = ProxySnapshot::default();
        snap.listeners_by_port.insert(80, vec![bucket]);
        snap
    }

    fn set_env(value: &'static str) -> crate::listener_filter::ListenerFilter {
        crate::listener_filter::ListenerFilter::SetHeader(HeaderName::from_static("x-env"), HeaderValue::from_static(value))
    }

    async fn routed_to(snap: &ProxySnapshot, headers: &HeaderMap) -> String {
        match plan_request(snap, challenge_facts(headers, "/", false), metrics()).await {
            Plan::Forward(f) => f.service_name.to_string(),
            Plan::Respond(r) => format!("status {}", r.status),
            Plan::NeedsBody(_) => "needs body".to_string(),
        }
    }

    #[tokio::test]
    async fn route_matching_sees_the_header_a_listener_filter_set() {
        let mut headers = HeaderMap::new();
        headers.insert("x-env", HeaderValue::from_static("one"));
        assert_eq!(routed_to(&env_split_snapshot(vec![]), &headers).await, "svc-one", "no filter: the client's value routes");
        assert_eq!(routed_to(&env_split_snapshot(vec![set_env("two")]), &headers).await, "svc-two", "the route for the original value is not chosen");
        assert_eq!(routed_to(&env_split_snapshot(vec![set_env("one"), set_env("two")]), &headers).await, "svc-two", "the last filter wins");
        assert_eq!(routed_to(&env_split_snapshot(vec![set_env("two"), set_env("one")]), &headers).await, "svc-one", "reversing the list reverses the outcome");
    }

    #[tokio::test]
    async fn the_upstream_request_carries_the_listener_filters_changes_before_the_routes() {
        let headers = HeaderMap::new();
        let Plan::Forward(f) = plan_request(&env_split_snapshot(vec![set_env("two")]), challenge_facts(&headers, "/", false), metrics()).await else {
            panic!("expected a forward")
        };
        let mut upstream = headers.clone();
        f.listener_headers.as_ref().expect("listener changes").apply(&mut upstream);
        f.request_headers.apply(&mut upstream);
        assert_eq!(upstream.get("x-env").unwrap(), "two");
        let Plan::Forward(plain) = plan_request(&env_split_snapshot(vec![]), challenge_facts(&headers, "/", false), metrics()).await else {
            panic!("expected a forward")
        };
        assert!(plain.listener_headers.is_none(), "a listener without filters adds nothing");
    }

    #[tokio::test]
    async fn a_listener_filter_denial_ends_the_request_before_route_matching() {
        let headers = HeaderMap::new();
        let snap = env_split_snapshot(vec![crate::listener_filter::ListenerFilter::Unresolved, set_env("one")]);
        assert_eq!(routed_to(&snap, &headers).await, "status 500");
        // Even a host with no routes on this listener gets the filter's answer.
        let mut other = headers.clone();
        other.insert("host", HeaderValue::from_static("acme.example.com"));
        let snap = env_split_snapshot(vec![crate::listener_filter::ListenerFilter::Unresolved]);
        let facts = RequestFacts { host: "nobody.example.com", ..challenge_facts(&other, "/", false) };
        let Plan::Respond(r) = plan_request(&snap, facts, metrics()).await else { panic!("expected a reply") };
        assert_eq!(r.status, 500, "the filter, not the 404, answers");
    }

    /// Tracing off (no tracer installed): no span, and the client's
    /// `traceparent` reaches the backend untouched. With a span, the backend's
    /// `traceparent` continues the client's trace with this span as parent.
    #[tokio::test]
    async fn forwarded_requests_carry_the_span_to_the_backend() {
        const CLIENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let snap = catch_all_snapshot("acme.example.com", "orders");
        let mut headers = HeaderMap::new();
        headers.insert(crate::otel::TRACEPARENT, HeaderValue::from_static(CLIENT));
        let Plan::Forward(mut f) = plan_request(&snap, challenge_facts(&headers, "/", false), metrics()).await else { panic!("expected a forward") };
        assert!(f.trace.is_none(), "tracing is off without an endpoint");
        let mut upstream = headers.clone();
        f.apply_trace(&mut upstream);
        assert_eq!(upstream.get(crate::otel::TRACEPARENT).unwrap(), CLIENT);

        f.trace = Some(crate::otel::test_span(&headers));
        f.apply_trace(&mut upstream);
        assert_eq!(upstream.get_all(crate::otel::TRACEPARENT).iter().count(), 1, "replaced, not appended");
        let sent = crate::otel::parse_traceparent(upstream[crate::otel::TRACEPARENT].as_bytes()).unwrap();
        let client = crate::otel::parse_traceparent(CLIENT.as_bytes()).unwrap();
        assert_eq!(sent.trace_id, client.trace_id);
        assert_ne!(sent.span_id, client.span_id);
        f.finish(200);

        // A tracestate is kept with the trace it belongs to, dropped with a new one.
        let mut continued = headers.clone();
        continued.insert(crate::otel::TRACESTATE, HeaderValue::from_static("vendor=1"));
        let mut upstream = continued.clone();
        f.apply_trace(&mut upstream);
        assert_eq!(upstream.get(crate::otel::TRACESTATE).unwrap(), "vendor=1");
        let mut orphan = HeaderMap::new();
        orphan.insert(crate::otel::TRACESTATE, HeaderValue::from_static("vendor=1"));
        f.trace = Some(crate::otel::test_span(&orphan));
        let mut upstream = orphan.clone();
        f.apply_trace(&mut upstream);
        assert!(!upstream.contains_key(crate::otel::TRACESTATE));
        assert!(upstream.contains_key(crate::otel::TRACEPARENT));
    }

    /// Kubernetes mode never registers tokens, so a challenge request routes
    /// to whatever HTTPRoute claims it (cert-manager's solver).
    #[tokio::test]
    async fn unknown_acme_tokens_route_as_usual() {
        crate::acme_challenge::set_http01("plan-token-other", "x");
        let snap = catch_all_snapshot("acme.example.com", "cm-acme-solver");
        let headers = HeaderMap::new();
        let plan = plan_request(&snap, challenge_facts(&headers, "/.well-known/acme-challenge/k8s-token", false), metrics()).await;
        crate::acme_challenge::clear_http01("plan-token-other");
        match plan {
            Plan::Forward(f) => assert_eq!(&*f.service_name, "cm-acme-solver"),
            Plan::Respond(r) => panic!("expected the solver route, got a {} reply", r.status),
            Plan::NeedsBody(_) => panic!("expected the solver route"),
        }
    }

    /// HTTP-01 is plain HTTP only; a TLS request for a pending token routes.
    #[tokio::test]
    async fn acme_http01_is_not_answered_over_tls() {
        crate::acme_challenge::set_http01("plan-token-tls", "plan-token-tls.thumbprint");
        let headers = HeaderMap::new();
        let plan = plan_request(
            &ProxySnapshot::default(),
            challenge_facts(&headers, "/.well-known/acme-challenge/plan-token-tls", true),
            metrics(),
        )
        .await;
        crate::acme_challenge::clear_http01("plan-token-tls");
        if let Plan::Respond(r) = &plan {
            assert_ne!(&r.body[..], b"plan-token-tls.thumbprint");
        }
    }

}
