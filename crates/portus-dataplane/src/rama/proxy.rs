//! The Rama request service: the core plans the request, this carries it
//! out with Rama's HTTP client.
//!
//! Rama 0.4 has its own HTTP types (headers, method, URI) rather than the
//! `http` crate's, so the core's header traits are implemented here on thin
//! newtypes and nothing is copied per request beyond what forwarding needs.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use log::{info, warn};
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::http::body::util::{BodyExt, Full};
use rama::http::io::upgrade::handle_upgrade;
use rama::http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, RETRY_AFTER, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING, UPGRADE,
    X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, X_REAL_IP,
};
use rama::http::{Body, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, StreamingBody, Version};
use rama::net::address::{Authority, Host};
use rama::net::Protocol;
use rama::net::uri::Uri;
use rama::net::client::{ConnectionError, ConnectionErrorDomain};
use rama::net::stream::SocketInfo;
use rama::tls::client::{ServerVerifyMode, TlsClientAuth, TlsServerName, TlsServerVerify};
use rama::tls::rustls::client::RustlsServerCertVerifier;
use rama::tls::SecureTransport;
use rama::Service;

use portus_dataplane_core::metrics::{status_label, ProxyMetrics};
use portus_dataplane_core::outlier::Outliers;
use portus_dataplane_core::plan::{
    apply_cors_response_headers, plan_request, should_retry_connect, Forward, HeaderSink, Plan, Reply,
    RequestFacts,
};
use portus_dataplane_core::router::{access_log_enabled, attempt_budget, should_retry_status, BodyFields, Credential, RequestHeaders, SnapshotSlot};
use portus_dataplane_core::types::BackendProtocol;

use super::body::{body_budget, scan_body};
use super::client::{Upstream, UpstreamTarget};
use super::usage::{observe, record_refusal, RequestSide};
use portus_dataplane_core::ai::usage::RefusalKind;
use portus_dataplane_core::ai::budget::{cost, exhausted_reply, now_micros, remaining_header, rewrite_model, BudgetPolicy, Scope, Verdict, FALLBACK_HEADER};
use portus_dataplane_core::ai::keys::{authorize, check_access, key_model_refusal, key_tool_refusal, may_call_any_tool, presented_key, upstream_unavailable_reply, Access, KeyInfo, Refusal};
use portus_dataplane_core::ai::jwt::{challenge_header, step_up_header, tool_refusal, UNNAMED_TOOL_REFUSAL};
use portus_dataplane_core::readiness::unix_now;
use portus_dataplane_core::ai::usage::Dialect;
use portus_dataplane_core::ai::mcp::{callable_tools_reply, error_body as mcp_error_body, split_session, tag_session, CODE_INTERNAL, CODE_INVALID_REQUEST};
use super::federation::{reply_deadline, MEMBER_REPLY_MAX};
use portus_dataplane_core::pool::endpoint_tag;
use portus_dataplane_core::ai::ledger::LedgerReporter;
use super::tls::{client_auth_for, upstream_tls_for, ClientCert};
use portus_dataplane_core::jwt::CLIENT_CERT_HEADER;

/// Set once the first compressed provider response was seen, so the warning
/// is logged once per process.
static UNREADABLE_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set once a key was refused before any ledger snapshot arrived, so the hint
/// is logged once per process.
static NO_SNAPSHOT_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Request bodies up to this size are buffered when the route allows retries,
/// so a failed attempt can be replayed. Larger bodies stream and get one
/// attempt.
const RETRY_BUFFER_MAX: u64 = 64 * 1024;

/// Every AI response carries the gateway's request id in this header; a
/// client may send its own id in it and finds it on the ledger row.
const REQUEST_ID_HEADER: &str = "x-portus-request-id";

/// Header names the request path touches, parsed once: a string key is
/// re-parsed on every lookup.
const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const MCP_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");

fn request_id_value(id: u64) -> http::HeaderValue {
    http::HeaderValue::from_str(&format!("{id:016x}")).unwrap_or_else(|_| http::HeaderValue::from_static(""))
}

/// Read view of Rama's header map for the core.
struct Headers<'a>(&'a HeaderMap);

impl RequestHeaders for Headers<'_> {
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.get(name).map(|v| v.as_bytes())
    }
    fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) {
        for (name, value) in self.0.iter() {
            f(name.as_str(), value.as_bytes());
        }
    }
}

/// Write view of Rama's header map for the core's mutations.
struct HeadersMut<'a>(&'a mut HeaderMap);

fn rama_name(name: &http::HeaderName) -> Option<HeaderName> {
    rama_name_str(name.as_str())
}

fn rama_name_str(name: &str) -> Option<HeaderName> {
    HeaderName::from_bytes(name.as_bytes()).ok()
}

fn rama_value(value: &http::HeaderValue) -> Option<HeaderValue> {
    HeaderValue::from_bytes(value.as_bytes()).ok()
}

impl HeaderSink for HeadersMut<'_> {
    fn get(&self, name: &http::HeaderName) -> Option<&[u8]> {
        self.0.get(name.as_str()).map(|v| v.as_bytes())
    }
    fn insert(&mut self, name: http::HeaderName, value: http::HeaderValue) {
        if let (Some(n), Some(v)) = (rama_name(&name), rama_value(&value)) {
            self.0.insert(n, v);
        }
    }
    fn append(&mut self, name: http::HeaderName, value: http::HeaderValue) {
        if let (Some(n), Some(v)) = (rama_name(&name), rama_value(&value)) {
            self.0.append(n, v);
        }
    }
    fn remove(&mut self, name: &http::HeaderName) {
        self.0.remove(name.as_str());
    }
}

pub struct ProxyService {
    snapshot: SnapshotSlot,
    metrics: Arc<ProxyMetrics>,
    outliers: Arc<Outliers>,
    pub(super) client: Upstream,
    /// Set when a ledger is configured: AI route responses are recorded.
    ledger: Option<Arc<LedgerReporter>>,
}

impl ProxyService {
    pub fn new(
        snapshot: SnapshotSlot,
        metrics: Arc<ProxyMetrics>,
        outliers: Arc<Outliers>,
        client: Upstream,
        ledger: Option<Arc<LedgerReporter>>,
    ) -> Self {
        Self { snapshot, metrics, outliers, client, ledger }
    }
}

impl Service<Request> for ProxyService {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        Ok(self.handle(req).await)
    }
}

/// The parts of the downstream request the upstream attempts are built from.
struct Incoming {
    method: Method,
    version: Version,
    /// The downstream URI; each attempt sends it with the backend as authority.
    uri: Uri,
}

#[derive(Debug, PartialEq)]
pub(super) enum AttemptError {
    /// Nothing reached the backend (dial, TLS handshake).
    Connect(String),
    /// Our own deadline fired.
    Timeout,
    /// The exchange failed after the connection was up.
    Exchange(String),
    /// The request body grew past the route's limit while streaming.
    BodyTooLarge,
}

impl ProxyService {
    async fn handle(&self, req: Request) -> Response {
        let start = Instant::now();

        let socket = req.extensions().get_ref::<SocketInfo>().map(|s| (s.local_addr(), s.peer_addr()));
        let local_port = socket.and_then(|(local, _)| local).map(|a| a.port).unwrap_or(80);
        let peer_ip: Option<IpAddr> = socket.map(|(_, peer)| peer.ip_addr);
        let sni: Option<String> = req
            .extensions()
            .get_ref::<SecureTransport>()
            .and_then(|s| s.client_hello())
            .and_then(|h| h.ext_server_name())
            .map(|d| d.as_str().to_string());
        let socket_is_tls = req.extensions().contains::<SecureTransport>();
        let client_cert: Option<Arc<str>> =
            req.extensions().get_ref::<ClientCert>().map(|c| Arc::clone(&c.thumbprint));

        // The Host value is a cheap handle on the request's own bytes; only an
        // HTTP/2 request without one copies the URI's host.
        let host_header: Option<HeaderValue> = req.headers().get(HOST).filter(|v| v.to_str().is_ok()).cloned();
        let uri_host: Option<String> = match host_header {
            Some(_) => None,
            None => req.uri().host().map(|h| h.to_string()),
        };
        let raw_host: &str = host_header.as_ref().and_then(|v| v.to_str().ok()).or(uri_host.as_deref()).unwrap_or("");
        let host = raw_host.split(':').next().unwrap_or(raw_host);

        // Plan, scanning the body first when the host's routes match on
        // body fields. The borrows of `req` end with each pass so the body
        // can be taken and replaced between them.
        let mut req = req;
        let mut body_fields: Option<BodyFields> = None;
        let mut unreadable: Option<String> = None;
        let (plan, logged) = loop {
            let step = {
                let path: std::borrow::Cow<'_, str> =
                    req.uri().path().map(|p| p.as_encoded_str()).unwrap_or(std::borrow::Cow::Borrowed("/"));
                let query: Option<std::borrow::Cow<'_, str>> = req.uri().query().map(|q| q.as_encoded_str());
                let target: std::borrow::Cow<'_, str> = match &query {
                    Some(q) => std::borrow::Cow::Owned(format!("{path}?{q}")),
                    None => std::borrow::Cow::Borrowed(&path),
                };
                let snap = self.snapshot.load();
                let facts = RequestFacts {
                    host,
                    path: &path,
                    path_and_query: &target,
                    query: query.as_deref(),
                    method: req.method().as_str(),
                    headers: &Headers(req.headers()),
                    local_port,
                    socket_is_tls,
                    sni: sni.as_deref(),
                    peer_ip,
                    client_cert: client_cert.as_deref(),
                    body_fields: body_fields.as_ref(),
                    body_ended: req.body().is_end_stream(),
                };
                match plan_request(&snap, facts, &self.metrics).await {
                    Plan::Respond(reply) => {
                        let status = reply.status;
                        self.metrics.request_total.with_label_values(&["no_route", status_label(status).as_str(), "http"]).inc();
                        self.metrics.request_duration.with_label_values(&["no_route", "http"]).observe(start.elapsed().as_secs_f64());
                        access_log(peer_ip, req.method().as_str(), &path, "no_route", status, start);
                        return reply_response(reply);
                    }
                    Plan::Forward(plan) => {
                        let logged = access_log_enabled().then(|| (req.method().as_str().to_string(), path.into_owned()));
                        Ok((plan, logged))
                    }
                    Plan::NeedsBody(need) => Err(need),
                }
            };
            match step {
                Ok(done) => break done,
                Err(need) => {
                    if body_fields.is_some() {
                        // The second pass asked again: the plan is inconsistent.
                        return status_response(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    let (parts, body) = req.into_parts();
                    match scan_body(body, need, body_budget()).await {
                        Ok(scanned) => {
                            body_fields = Some(scanned.fields);
                            unreadable = scanned.unreadable;
                            req = Request::from_parts(parts, scanned.body);
                        }
                        Err(status) => {
                            let mut resp = status_response(status);
                            if status == StatusCode::SERVICE_UNAVAILABLE {
                                resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("1"));
                            }
                            return resp;
                        }
                    }
                }
            }
        };
        // R-64: the tool check reads the fields above, the server reads the
        // body (a federation forwards it whole for all but tools/call);
        // refuse a body they could disagree on. A content-encoded body was
        // scanned as its compressed bytes, which the server decodes first.
        let encoding = req.headers().get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()).filter(|e| !e.trim().eq_ignore_ascii_case("identity"));
        let why = match (encoding, body_fields.is_some()) {
            (Some(e), true) => Some(format!("the body is content-encoded ({e}); send MCP requests uncompressed")),
            _ => unreadable,
        };
        if let (Some(why), Some(ai)) = (why.as_deref(), plan.ai.as_ref())
            && ai.dialect == Dialect::Mcp
        {
            plan.finish(400);
            if let Some((method, path)) = &logged {
                access_log(peer_ip, method, path, plan.service_name.as_ref(), 400, start);
            }
            let message = format!("the request body cannot be read unambiguously: {why}");
            return reply_response(Reply::json(400, mcp_error_body(None, CODE_INVALID_REQUEST, &message)));
        }
        // HTTP/2 carries the authority in `:authority`, not a `Host` header;
        // the backend must still see the client's authority, not ours.
        let authority = if req.headers().contains_key(HOST) {
            None
        } else {
            req.uri().authority().map(|a| a.to_string())
        };

        let request_bytes: u64 = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        // Portus API key: one hash and one lookup against the ledger's
        // snapshot. The client's credential never reaches the provider; the
        // route's mutations set the provider's own.
        let mut key_id = 0;
        let mut tenant: Option<Arc<str>> = None;
        let mut who_name: Option<Arc<str>> = None;
        // The user a trusted caller acts for (auth.onBehalfOf), and whether
        // the caller proved itself with a JWT rather than a Portus key.
        let mut on_behalf_of: Option<String> = None;
        let mut via_jwt = false;
        // The caller, once allowed: its act chain and issuer go on the
        // record, and its grants filter tools/list.
        let mut caller: Option<KeyInfo> = None;
        // A key's own budgets replace the route policy's limit for its
        // counters: one for token policies, one for call policies.
        let (mut key_token_limit, mut key_call_limit) = (0u64, 0u64);
        // One id per request: the ledger row carries it and the client gets
        // it back in x-portus-request-id; the client's own id, if it sent
        // one in the same header, is recorded next to it.
        let gateway_request_id: u64 = if plan.ai.is_some() { rand::random() } else { 0 };
        let client_request_id: Option<String> = plan.ai.as_ref().and_then(|_| {
            req.headers().get(REQUEST_ID_HEADER).and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| !v.is_empty() && v.len() <= 64).map(str::to_string)
        });
        let field = |key: &str| body_fields.as_ref().and_then(|f| f.iter().find(|(k, _)| *k == key)).map(|(_, v)| v.as_str());
        let model = field("model");
        // The JSON-RPC id, as JSON text, for MCP refusals to echo.
        let request_id = field("id");
        // What the key's allow lists judge: the model for LLM requests, the
        // tool for an MCP tools/call, nothing else for the rest of MCP.
        let access = match plan.ai.as_ref().map(|ai| ai.dialect) {
            Some(Dialect::Mcp) if field("method") == Some("tools/call") => Access::ToolCall(field("tool")),
            Some(Dialect::Mcp) => Access::Other,
            _ => Access::Model(model),
        };
        let subject = match access {
            Access::ToolCall(t) => t,
            _ => model,
        };
        let credential = plan.ai.as_ref().map_or(Credential::Open, |ai| ai.credential(presented_key(&Headers(req.headers()))));
        if let Some(ai) = plan.ai.as_ref().filter(|_| credential != Credential::Open) {
            // Who is calling: a Portus key from the snapshot, or, on a route
            // with auth.jwt, a bearer JWT verified against the issuer's keys
            // (cached by hash once verified). Then what they may do.
            let identity: Result<KeyInfo, Refusal> = match self.ledger.as_ref() {
                Some(ledger) => {
                    let keys = ledger.keys.load();
                    let request_headers = Headers(req.headers());
                    let bearer = presented_key(&request_headers);
                    match (credential, ai.jwt.as_ref(), bearer) {
                        (Credential::Jwt, Some(policy), Some(token)) => {
                            via_jwt = true;
                            let config = self.snapshot.load();
                            ledger.tokens.get_or_verify(token, client_cert.as_deref(), policy, &config.jwks, unix_now()).ok_or(Refusal::Unauthenticated)
                        }
                        (Credential::ApiKey, _, _) => authorize(&keys, &request_headers, Access::Other, unix_now()).cloned(),
                        _ => Err(Refusal::Unauthenticated),
                    }
                }
                None => Err(Refusal::Unauthenticated),
            };
            if identity.is_err()
                && let Some(ledger) = self.ledger.as_ref()
                && ledger.keys.load().version == 0
                && !NO_SNAPSHOT_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                warn!("refusing a key-requiring request: no key snapshot from the ledger has arrived yet (is the ledger reachable over gRPC?)");
            }
            let known: Option<KeyInfo> = identity.as_ref().ok().cloned();
            let verdict = identity.and_then(|info| check_access(&info, access).map(|_| info));
            match verdict {
                Ok(info) => {
                    key_id = info.id;
                    tenant = Some(Arc::clone(&info.tenant));
                    who_name = Some(Arc::clone(&info.name));
                    (key_token_limit, key_call_limit) = (info.token_limit, info.call_limit);
                    if let Some(policy) = ai.on_behalf_of.as_ref() {
                        on_behalf_of = policy.user(&Headers(req.headers()), &info).map(str::to_string);
                    }
                    // A delegated token: the agent is charged, the user is the subject.
                    if on_behalf_of.is_none() {
                        on_behalf_of = info.acting_for.as_deref().map(str::to_string);
                    }
                    caller = Some(info);
                }
                Err(refusal) => {
                    let mut reply = match (refusal, ai.jwt.as_ref(), known.as_ref(), subject) {
                        (Refusal::ToolNotAllowed, Some(policy), Some(info), Some(tool)) if via_jwt => refusal.reply_with(ai.dialect, &tool_refusal(policy, info, tool), request_id),
                        (Refusal::ToolNotAllowed, _, Some(info), Some(tool)) if !via_jwt => refusal.reply_with(ai.dialect, &key_tool_refusal(info, tool), request_id),
                        (Refusal::ModelNotAllowed, _, Some(info), model) => refusal.reply_with(ai.dialect, &key_model_refusal(info, model), request_id),
                        (Refusal::ToolNotAllowed, Some(_), Some(_), None) if via_jwt => refusal.reply_with(ai.dialect, UNNAMED_TOOL_REFUSAL, request_id),
                        (Refusal::Unauthenticated, ..) => refusal.reply_with(ai.dialect, ai.unauthenticated_message(), request_id),
                        _ => refusal.reply(ai.dialect, subject, request_id),
                    };
                    // A route that accepts OAuth tokens tells the client where
                    // its metadata is, so the login flow can start from here.
                    if refusal == Refusal::Unauthenticated
                        && let Some(policy) = ai.jwt.as_ref()
                    {
                        let scheme = if socket_is_tls { "https" } else { "http" };
                        let path_only = req.uri().path().map(|p| p.as_encoded_str().into_owned()).unwrap_or_else(|| "/".to_string());
                        let presented = presented_key(&Headers(req.headers())).is_some();
                        if let Ok(v) = http::HeaderValue::from_str(&challenge_header(scheme, host, &path_only, policy, presented)) {
                            reply = reply.with_header(http::header::WWW_AUTHENTICATE, v);
                        }
                    }
                    // An OAuth caller refused a tool its scope could grant is
                    // told which scopes to come back with (MCP step-up).
                    if refusal == Refusal::ToolNotAllowed
                        && via_jwt
                        && let (Some(policy), Some(info), Some(tool)) = (ai.jwt.as_ref(), known.as_ref(), subject)
                    {
                        let scheme = if socket_is_tls { "https" } else { "http" };
                        let path_only = req.uri().path().map(|p| p.as_encoded_str().into_owned()).unwrap_or_else(|| "/".to_string());
                        if let Some(v) = step_up_header(scheme, host, &path_only, policy, &info.allowed_tools, tool).and_then(|h| http::HeaderValue::from_str(&h).ok()) {
                            reply = reply.with_header(http::header::WWW_AUTHENTICATE, v);
                        }
                    }
                    let reply = reply.with_header(http::header::HeaderName::from_static(REQUEST_ID_HEADER), request_id_value(gateway_request_id));
                    let status = reply.status;
                    plan.finish(status);
                    if let Some(ledger) = self.ledger.as_ref() {
                        // A model or tool refusal knows its subject; an authentication one does not.
                        // A trusted caller's refusal is the named user's refusal.
                        let key_id = known.as_ref().map(|k| k.id).unwrap_or(0);
                        let request_headers = Headers(req.headers());
                        let vouched: Option<&str> = match (ai.on_behalf_of.as_ref(), known.as_ref()) {
                            (Some(policy), Some(k)) => policy.user(&request_headers, k),
                            _ => None,
                        };
                        let side = RequestSide {
                            ai,
                            host,
                            body_fields: body_fields.as_ref(),
                            request_bytes,
                            start,
                            key_id,
                            tenant: known.as_ref().map(|k| k.tenant.as_ref()),
                            subject: vouched.or(known.as_ref().map(|k| k.name.as_ref())),
                            on_behalf_of: vouched,
                            request_id: gateway_request_id,
                            client_request_id: client_request_id.as_deref(),
                            rule: known.as_ref().map(|_| if via_jwt { "jwt" } else { "key" }),
                            reservation: None,
                            caller: known.as_ref(),
                        };
                        record_refusal(status, refusal.kind(), side, &ledger.ring);
                    }
                    if let Some((method, path)) = &logged {
                        access_log(peer_ip, method, path, plan.service_name.as_ref(), status, start);
                    }
                    return reply_response(reply);
                }
            }
            req.headers_mut().remove(X_API_KEY);
            req.headers_mut().remove(AUTHORIZATION);
            // The user's name is for the ledger, never for the provider.
            if let Some(policy) = ai.on_behalf_of.as_ref()
                && let Some(n) = rama_name_str(&policy.header)
            {
                req.headers_mut().remove(n);
            }
        }
        // Who the row names: the vouched-for user, else the key or OAuth subject.
        let acting: Option<Arc<str>> = on_behalf_of.as_deref().map(Arc::from).or_else(|| who_name.clone());
        // The provider's credential is minted by the controller and none is
        // held: refuse here rather than send the request without it.
        if let Some(ai) = plan.ai.as_ref()
            && let Some(why) = ai.upstream_unavailable.as_ref()
        {
            let reply = upstream_unavailable_reply(ai.dialect, why, request_id)
                .with_header(http::header::HeaderName::from_static(REQUEST_ID_HEADER), request_id_value(gateway_request_id));
            let status = reply.status;
            plan.finish(status);
            if let Some(ledger) = self.ledger.as_ref() {
                let side = RequestSide {
                    ai,
                    host,
                    body_fields: body_fields.as_ref(),
                    request_bytes,
                    start,
                    key_id,
                    tenant: tenant.as_deref(),
                    subject: acting.as_deref(),
                    on_behalf_of: on_behalf_of.as_deref(),
                    request_id: gateway_request_id,
                    client_request_id: client_request_id.as_deref(),
                    rule: None,
                    reservation: None,
                    caller: caller.as_ref(),
                };
                record_refusal(status, RefusalKind::UpstreamCredentialUnavailable, side, &ledger.ring);
            }
            if let Some((method, path)) = &logged {
                access_log(peer_ip, method, path, plan.service_name.as_ref(), status, start);
            }
            return reply_response(reply);
        }
        // Token budget: reserve an estimate against the subject's counter
        // (one atomic), settle to the real count when the response ends. The
        // counter syncs with the ledger in the background.
        let mut reservation = None;
        let mut remaining_after: Option<i64> = None;
        // A spent token budget with onExhausted.fallbackModel: the model the
        // request goes to instead, and the rule its row records.
        let mut fallback: Option<(Arc<str>, String)> = None;
        if let (Some(ai), Some(route_budget)) = (plan.ai.as_ref(), plan.ai.as_ref().and_then(|ai| ai.budget.as_ref())) {
            let key_budget = route_budget.for_key(key_token_limit, key_call_limit);
            let budget = key_budget.as_ref().unwrap_or(route_budget);
            let subject: Arc<str> = match budget.per {
                Scope::Key if key_id != 0 => Arc::from(key_id.to_string()),
                Scope::Key => Arc::from("anonymous"),
                Scope::Tenant => tenant.clone().unwrap_or_else(|| Arc::from("anonymous")),
                Scope::Route => Arc::from("route"),
                // The user behind the call, under the key that vouched for
                // it, so two hubs naming the same user do not share a counter.
                Scope::Subject => Arc::from(format!("{key_id}:{}", acting.as_deref().unwrap_or("anonymous"))),
            };
            let max_tokens = field("max_tokens").and_then(|v| v.parse::<u64>().ok());
            let cost = cost(budget.unit, max_tokens, request_bytes);
            let verdict = self.budget_verdict(budget, &subject, cost).await;
            let spent = matches!(verdict, Verdict::Exhausted { .. });
            let mut refuse = match verdict {
                Verdict::Allow(r) => {
                    remaining_after = Some(r.remaining());
                    reservation = Some(r);
                    None
                }
                Verdict::Exhausted { retry_after_secs, remaining, needed } => Some((retry_after_secs, remaining, needed)),
                Verdict::Unknown if budget.fail_open => None,
                Verdict::Unknown => Some((1, 0, cost)),
            };
            // Spent, not unknown: a fallback model finishes the turn from the
            // overflow allowance instead of a 429.
            if spent
                && ai.dialect != Dialect::Mcp
                && let (Some(fb), Some(overflow)) = (budget.fallback.as_ref(), budget.overflow())
                && model.is_some_and(|m| m != fb.model.as_ref())
                && let Verdict::Allow(r) = self.budget_verdict(&overflow, &subject, cost).await
            {
                reservation = Some(r);
                remaining_after = Some(0);
                refuse = None;
                fallback = Some((Arc::clone(&fb.model), format!("{}#fallback", budget.id)));
            }
            if let Some((retry, remaining, needed)) = refuse {
                let reply = exhausted_reply(ai.dialect, budget.unit, retry, remaining, needed, request_id)
                    .with_header(http::header::HeaderName::from_static(REQUEST_ID_HEADER), request_id_value(gateway_request_id));
                let status = reply.status;
                plan.finish(status);
                if let Some(ledger) = self.ledger.as_ref() {
                    let side = RequestSide { ai, host, body_fields: body_fields.as_ref(), request_bytes, start, key_id, tenant: tenant.as_deref(), subject: acting.as_deref(), on_behalf_of: on_behalf_of.as_deref(), request_id: gateway_request_id, client_request_id: client_request_id.as_deref(), rule: Some(budget.id.as_ref()), reservation: None, caller: caller.as_ref() };
                    record_refusal(status, RefusalKind::BudgetExhausted, side, &ledger.ring);
                }
                if let Some((method, path)) = &logged {
                    access_log(peer_ip, method, path, plan.service_name.as_ref(), status, start);
                }
                return reply_response(reply);
            }
        }
        // The fallback model goes into the body; everything else is replayed as sent.
        if let Some((model, _)) = &fallback {
            let (mut parts, body) = req.into_parts();
            let bytes = match body.limited(portus_dataplane_core::plan::AI_BODY_SCAN_LIMIT).collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => return status_response(StatusCode::PAYLOAD_TOO_LARGE),
            };
            let Some(rewritten) = rewrite_model(&bytes, model) else { return status_response(StatusCode::BAD_REQUEST) };
            parts.headers.insert(CONTENT_LENGTH, HeaderValue::from(rewritten.len()));
            parts.headers.remove(TRANSFER_ENCODING);
            req = Request::from_parts(parts, Body::new(Full::new(Bytes::from(rewritten))));
        }
        // A federated MCP route fans out to its members instead of forwarding.
        let federation = plan.ai.as_ref().and_then(|ai| ai.federation.as_ref()).and_then(|id| {
            let snap = self.snapshot.load_full();
            snap.federations.get(id).cloned().map(|f| (f, snap))
        });
        // A caller limited to some tools is shown only those.
        let lister = caller
            .as_ref()
            .filter(|c| plan.ai.as_ref().is_some_and(|ai| ai.dialect == Dialect::Mcp) && field("method") == Some("tools/list") && !may_call_any_tool(c));
        let mut response = match federation {
            Some((fed, snap)) => self.federate(req, &plan, &fed, &snap.lbs, body_fields.as_ref(), request_id, lister).await,
            None => {
                let forwarded = self.forward(req, &plan, peer_ip, socket_is_tls, authority, start).await;
                match lister {
                    Some(info) => callable_tools_only(forwarded, info, request_id, reply_deadline(&plan)).await,
                    None => forwarded,
                }
            }
        };
        if let Some((model, _)) = &fallback
            && let (Some(n), Ok(v)) = (rama_name_str(FALLBACK_HEADER), HeaderValue::from_str(model))
        {
            response.headers_mut().insert(n, v);
        }

        let status = response.status().as_u16();
        if let (Some(remaining), Some(budget)) = (remaining_after, plan.ai.as_ref().and_then(|ai| ai.budget.as_ref()))
            && let Some(n) = rama_name(remaining_header(budget.unit))
        {
            response.headers_mut().insert(n, HeaderValue::from(remaining.max(0)));
        }
        if plan.ai.is_some()
            && let Some(n) = rama_name_str(REQUEST_ID_HEADER)
            && let Ok(v) = HeaderValue::from_str(&format!("{gateway_request_id:016x}"))
        {
            response.headers_mut().insert(n, v);
        }
        if let (Some(ai), Some(ledger)) = (plan.ai.as_ref(), self.ledger.as_ref()) {
            let side = RequestSide { ai, host, body_fields: body_fields.as_ref(), request_bytes, start, key_id, tenant: tenant.as_deref(), subject: acting.as_deref(), on_behalf_of: on_behalf_of.as_deref(), request_id: gateway_request_id, client_request_id: client_request_id.as_deref(), rule: fallback.as_ref().map(|(_, rule)| rule.as_str()), reservation, caller: caller.as_ref() };
            let body = std::mem::replace(response.body_mut(), Body::empty());
            // A provider that compressed anyway cannot be metered; say so once.
            let readable = response
                .headers()
                .get(CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .is_none_or(|v| v.trim().eq_ignore_ascii_case("identity") || v.trim().is_empty());
            if !readable && !UNREADABLE_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                warn!("provider {} answered with content-encoding {:?} despite accept-encoding: identity; its usage cannot be metered", ai.provider, response.headers().get(CONTENT_ENCODING));
            }
            *response.body_mut() = observe(body, status, side, Arc::clone(&ledger.ring), readable);
        }
        let host_label = plan.service_name.as_ref();
        plan.finish(status);
        plan.metrics.duration.observe(start.elapsed().as_secs_f64());
        if let Some(cb) = &plan.circuit_breaker {
            if status >= 500 {
                cb.record_failure();
            } else {
                cb.record_success();
            }
            self.metrics.circuit_breaker_state.with_label_values(&[host_label]).set(cb.current_state() as i64);
        }
        if let Some(cl) = &plan.connection_limiter {
            cl.release();
        }
        if let Some((method, path)) = &logged {
            access_log(peer_ip, method, path, host_label, status, start);
        }
        response
    }

    async fn forward(
        &self,
        req: Request,
        plan: &Forward,
        peer_ip: Option<IpAddr>,
        socket_is_tls: bool,
        authority: Option<String>,
        arrived: Instant,
    ) -> Response {
        let Some(pool) = plan.pool.as_ref() else {
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        };

        // An HTTP/1 upgrade (WebSocket): once the backend answers 101 the two
        // upgraded byte streams are joined. The downstream half is only
        // available after the 101 has been written, so it is taken as a future
        // now and awaited in a spawned task.
        let is_upgrade = req.version() <= Version::HTTP_11
            && req
                .headers()
                .get(CONNECTION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
            && req.headers().contains_key(UPGRADE);
        let downstream_upgrade = is_upgrade.then(|| handle_upgrade(&req));

        let (parts, body) = req.into_parts();
        // Content-Length bodies were checked when planning; this bounds the
        // chunked and streamed ones as they flow to the backend.
        let body = if plan.max_request_body_bytes > 0 {
            body.limited(usize::try_from(plan.max_request_body_bytes).unwrap_or(usize::MAX))
        } else {
            body
        };
        let method = parts.method;
        let version = parts.version;
        let uri = parts.uri;
        let mut headers = parts.headers;
        if let Some(authority) = authority
            && !headers.contains_key(HOST)
            && let Ok(v) = HeaderValue::from_str(&authority)
        {
            headers.insert(HOST, v);
        }

        // Headers the backend sees: the forwarded set, host rewrite and the
        // route's mutations, applied once; retries reuse the result.
        set_forwarded_headers(&mut headers, peer_ip, socket_is_tls);
        set_client_cert_header(&mut headers, parts.extensions.get_ref::<ClientCert>().map(|c| c.header.as_ref()));
        if let Some(new_host) = &plan.rewrite_hostname
            && let Ok(v) = HeaderValue::from_str(new_host)
        {
            headers.insert(HOST, v);
        }
        if let Some(listener) = &plan.listener_headers {
            listener.apply(&mut HeadersMut(&mut headers));
        }
        plan.request_headers.apply(&mut HeadersMut(&mut headers));
        if let Some(auth) = &plan.auth_headers {
            auth.apply(&mut HeadersMut(&mut headers));
        }
        plan.apply_trace(&mut HeadersMut(&mut headers));
        // The usage tracker reads the provider's response bytes, so the
        // provider must not compress them: SDKs ask for gzip and Anthropic
        // compresses SSE streams, which left streamed calls unmetered.
        if plan.ai.is_some() {
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }

        // Bodies are buffered for replay only when the route retries and the
        // body is small; otherwise the body streams once and there is no retry.
        let mut streaming: Option<Body> = None;
        let mut buffered: Option<Bytes> = None;
        let small = StreamingBody::size_hint(&body).exact().is_some_and(|n| n <= RETRY_BUFFER_MAX);
        if plan.max_retries > 0 && small {
            match body.collect().await {
                Ok(collected) => buffered = Some(collected.to_bytes()),
                Err(_) => return status_response(StatusCode::BAD_REQUEST),
            }
        } else {
            streaming = Some(body);
        }
        let retrying = buffered.is_some();
        let mut retries_left = if retrying { plan.max_retries } else { 0 };
        // `timeouts.request` runs from the request's arrival across every
        // retry; each attempt is also held to `backendRequest` (folded into
        // read_timeout), else the connect timeout.
        let request_deadline = plan.request_timeout.map(|t| arrived + t);
        let mut incoming = Incoming { method, version, uri };
        // An MCP session stays on the endpoint that created it: the session
        // id a client holds is the endpoint's tag in front of the server's own
        // id. The server sees only its id; the tag picks the endpoint.
        let pin_sessions = plan.ai.as_ref().is_some_and(|ai| ai.session_affinity);
        let mut session_tag: Option<String> = None;
        let mut session_present = false;
        if pin_sessions
            && let Some(value) = headers.get(MCP_SESSION_ID).and_then(|v| v.to_str().ok()).map(str::to_string)
        {
            session_present = true;
            let (tag, server_id) = split_session(&value);
            session_tag = tag.map(str::to_string);
            if tag.is_some()
                && let Ok(v) = HeaderValue::from_str(server_id)
            {
                headers.insert(MCP_SESSION_ID, v);
            }
        }

        let mut response = loop {
            let picked = match session_tag.as_deref().and_then(|t| pool.endpoint_by_tag(t)) {
                Some(pinned) => Some(pinned),
                // No tag, or the pinned endpoint is gone: any endpoint; the
                // server answers 404 for a session it does not know and the
                // client re-initialises.
                None => pool.select(),
            };
            let Some(backend) = picked else {
                return status_response(StatusCode::INTERNAL_SERVER_ERROR);
            };
            let body = match (&buffered, streaming.take()) {
                (Some(b), _) => Body::new(Full::new(b.clone())),
                (None, Some(b)) => b,
                (None, None) => return status_response(StatusCode::BAD_GATEWAY),
            };
            // The single-attempt path moves the headers and the URI (a shared
            // URI would be copied when its authority is set); only a retrying
            // request pays for clones.
            let (attempt_headers, attempt_uri) = if retrying {
                (headers.clone(), incoming.uri.clone())
            } else {
                (std::mem::take(&mut headers), std::mem::take(&mut incoming.uri))
            };
            let (upstream, target) = self.upstream_request(&incoming, attempt_uri, attempt_headers, plan, backend, body);
            let budget = attempt_budget(plan.read_timeout.or(plan.connect_timeout), request_deadline, Instant::now());
            let outcome = if budget == Some(Duration::ZERO) {
                Err(AttemptError::Timeout)
            } else {
                self.attempt(upstream, target, budget).await
            };
            match outcome {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if pin_sessions {
                        // The spec says 404 for a session the server does not
                        // know; the TypeScript SDK answers 400. Either way the
                        // client re-initialises.
                        if (status == 404 || status == 400)
                            && session_present
                            && let Some(ai) = plan.ai.as_ref()
                        {
                            self.metrics.mcp_session_rehomed_total.with_label_values(&[ai.provider.as_ref()]).inc();
                        }
                        // A session the server created (or echoed) leaves
                        // tagged with the endpoint that holds it.
                        if let Some(id) = resp.headers().get(MCP_SESSION_ID).and_then(|v| v.to_str().ok()).map(str::to_string)
                            && split_session(&id).0.is_none()
                            && let Ok(v) = HeaderValue::from_str(&tag_session(&endpoint_tag(&backend), &id))
                        {
                            resp.headers_mut().insert(MCP_SESSION_ID, v);
                        }
                    }
                    if let Some(out) = self.outliers.responded(pool, &backend, status) {
                        self.note_ejection(plan, &backend, out, &format!("{status} responses in a row"));
                    }
                    if should_retry_status(status, &plan.retry_codes, retries_left) {
                        retries_left -= 1;
                        info!("upstream {} answered {status}, retrying ({retries_left} left)", plan.service_name);
                        continue;
                    }
                    break resp;
                }
                Err(AttemptError::Connect(why)) => {
                    self.metrics.upstream_connect_errors_total.with_label_values(&[plan.service_name.as_ref()]).inc();
                    if let Some(out) = self.outliers.connect_failed(pool, &backend) {
                        self.note_ejection(plan, &backend, out, "a connect failure");
                    }
                    if should_retry_connect(&plan.retry_on, retries_left) {
                        retries_left -= 1;
                        warn!("upstream connect failed for {} ({why}), retrying ({retries_left} left)", plan.service_name);
                        continue;
                    }
                    warn!("upstream connect failed for {}: {why}", plan.service_name);
                    break status_response(StatusCode::BAD_GATEWAY);
                }
                Err(AttemptError::Timeout) => {
                    break status_response(if plan.has_timeout {
                        StatusCode::GATEWAY_TIMEOUT
                    } else {
                        StatusCode::BAD_GATEWAY
                    });
                }
                Err(AttemptError::Exchange(why)) => {
                    warn!("upstream exchange with {} failed: {why}", plan.service_name);
                    break status_response(StatusCode::BAD_GATEWAY);
                }
                Err(AttemptError::BodyTooLarge) => {
                    let mut resp = status_response(StatusCode::PAYLOAD_TOO_LARGE);
                    // The unread remainder of the body would otherwise be
                    // parsed as the next request on this connection.
                    resp.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
                    break resp;
                }
            }
        };

        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(downstream) = downstream_upgrade
        {
            let upstream = handle_upgrade(&response);
            let service = plan.service_name.clone();
            tokio::spawn(async move {
                match tokio::join!(downstream, upstream) {
                    (Ok(mut down), Ok(mut up)) => {
                        if let Err(e) = tokio::io::copy_bidirectional(&mut down, &mut up).await {
                            log::debug!("upgraded connection to {service} ended: {e}");
                        }
                    }
                    (d, u) => warn!(
                        "upgrade to {service} not completed: downstream {:?}, upstream {:?}",
                        d.err().map(|e| e.to_string()),
                        u.err().map(|e| e.to_string())
                    ),
                }
            });
            return response;
        }

        let mut sink = HeadersMut(response.headers_mut());
        plan.response_headers.apply(&mut sink);
        if let Some((origin, cors, has_credentials)) = &plan.cors {
            apply_cors_response_headers(&mut sink, origin, cors, *has_credentials);
        }
        response
    }

    /// The budget's answer for one request, giving a subject this pod has
    /// not synced in this window one bounded chance to hear from the ledger
    /// before the fail-open/closed knob decides.
    async fn budget_verdict(&self, budget: &BudgetPolicy, subject: &Arc<str>, cost: u64) -> Verdict {
        let Some(ledger) = self.ledger.as_ref() else { return Verdict::Unknown };
        // A view older than a sync interval is refreshed first: other pods
        // may have spent this subject's budget since this pod last heard.
        if let Some(counter) = ledger.budgets.refresh_if_stale(budget, subject, now_micros()) {
            counter.wait_for_sync(Duration::from_millis(250)).await;
        }
        let v = ledger.budgets.check(budget, subject, cost, now_micros());
        if v != Verdict::Unknown {
            return v;
        }
        ledger.budgets.counter(budget, subject).wait_for_sync(Duration::from_millis(250)).await;
        ledger.budgets.check(budget, subject, cost, now_micros())
    }

    pub(super) async fn attempt(&self, req: Request, target: UpstreamTarget, deadline: Option<Duration>) -> Result<Response, AttemptError> {
        let fut = self.client.send(req, target);
        let result = match deadline {
            Some(d) => match tokio::time::timeout(d, fut).await {
                Ok(r) => r,
                Err(_) => return Err(AttemptError::Timeout),
            },
            None => fut.await,
        };
        result.map_err(|e| classify(&e))
    }

    /// The request one attempt sends and where it goes: same method and
    /// target, the backend as the URI authority, the prepared headers, and
    /// the TLS parameters as request extensions (read only when dialling).
    fn upstream_request(
        &self,
        incoming: &Incoming,
        uri: Uri,
        headers: HeaderMap,
        plan: &Forward,
        backend: SocketAddr,
        body: Body,
    ) -> (Request, UpstreamTarget) {
        let use_tls = plan.backend_tls.is_some() || plan.upstream_tls;
        // The downstream URI with the backend as authority: path and query
        // pass through untouched, no string round-trip. A URL rewrite is the
        // one case that re-parses.
        let mut uri = match &plan.rewrite_path {
            Some(path) => format!("http://{backend}{path}").parse().unwrap_or(uri),
            None => uri,
        };
        uri.set_scheme(if use_tls { Protocol::HTTPS } else { Protocol::HTTP });
        uri.set_authority(Authority::from(backend));
        let h2 = matches!(plan.protocol, BackendProtocol::Grpc | BackendProtocol::H2c);
        let version = if h2 {
            Version::HTTP_2
        } else if incoming.version == Version::HTTP_2 {
            Version::HTTP_11
        } else {
            incoming.version
        };

        let mut req = Request::new(body);
        *req.method_mut() = incoming.method.clone();
        *req.uri_mut() = uri;
        *req.version_mut() = version;
        *req.headers_mut() = headers;

        let ext = req.extensions();
        let mut tls_key: u64 = 0;
        if use_tls {
            let sni = plan.backend_tls.as_ref().map(|b| b.hostname.as_ref()).unwrap_or(plan.upstream_sni.as_ref());
            if !sni.is_empty()
                && let Ok(host) = Host::try_from(sni)
            {
                ext.insert(TlsServerName(host));
            }
            match plan.backend_tls.as_deref() {
                Some(btls) => {
                    let view = upstream_tls_for(btls);
                    ext.insert(view.trust.clone());
                    if let Some(verifier) = &view.verifier {
                        ext.insert(RustlsServerCertVerifier(Arc::clone(verifier)));
                    }
                    tls_key ^= view.key;
                }
                None if !plan.upstream_verify => {
                    ext.insert(TlsServerVerify(ServerVerifyMode::Disable));
                    tls_key ^= 1;
                }
                None => {}
            }
            if let Some(identity) = plan.client_identity.as_ref() {
                if let Some(auth) = client_auth_for(identity).as_ref() {
                    ext.insert(TlsClientAuth(auth.clone()));
                }
                tls_key ^= (Arc::as_ptr(identity) as usize as u64).rotate_left(17);
            }
            // Plaintext and TLS never share a key even when nothing else differs.
            tls_key |= 1 << 63;
        }
        (req, UpstreamTarget { addr: backend, tls: use_tls, tls_key, h2 })
    }

    fn note_ejection(&self, plan: &Forward, addr: &SocketAddr, out: Duration, why: &str) {
        let svc = plan.service_name.as_ref();
        self.metrics.upstream_ejections_total.with_label_values(&[svc]).inc();
        warn!("ejected {addr} from {svc}:{} for {out:?} after {why}", plan.port);
    }
}

/// An IP address as text without a heap allocation (an IPv6 address is at
/// most 39 characters).
fn ip_text(ip: IpAddr) -> arrayvec::ArrayString<45> {
    let mut buf = arrayvec::ArrayString::<45>::new();
    let _ = std::fmt::Write::write_fmt(&mut buf, format_args!("{ip}"));
    buf
}

/// What the backend learns about the client: its address appended to
/// `X-Forwarded-For` (and in `X-Real-IP`), and the scheme and Host it used in
/// `X-Forwarded-Proto` and `X-Forwarded-Host`. Those two come only from the
/// connection and replace a client's own values, so a client on plain HTTP
/// cannot claim HTTPS. Call before any Host rewrite: it records the Host the
/// client asked for.
fn set_forwarded_headers(headers: &mut HeaderMap, peer_ip: Option<IpAddr>, socket_is_tls: bool) {
    if let Some(ip) = peer_ip
        && let Ok(ip_value) = HeaderValue::from_str(&ip_text(ip))
    {
        let xff = match headers.get(X_FORWARDED_FOR) {
            Some(existing) => {
                let mut merged = existing.as_bytes().to_vec();
                merged.extend_from_slice(b", ");
                merged.extend_from_slice(ip_value.as_bytes());
                HeaderValue::from_bytes(&merged).unwrap_or_else(|_| ip_value.clone())
            }
            None => ip_value.clone(),
        };
        headers.insert(X_FORWARDED_FOR, xff);
        headers.insert(X_REAL_IP, ip_value);
    }
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static(if socket_is_tls { "https" } else { "http" }));
    match headers.get(HOST).cloned() {
        Some(host) => {
            headers.insert(X_FORWARDED_HOST, host);
        }
        None => {
            headers.remove(X_FORWARDED_HOST);
        }
    }
}

/// The connection's client certificate chain, as the backend sees it. It
/// comes only from the connection: a value the client sent is removed first.
fn set_client_cert_header(headers: &mut HeaderMap, chain: Option<&str>) {
    headers.remove(CLIENT_CERT_HEADER);
    if let Some(v) = chain.and_then(|t| HeaderValue::from_str(t).ok()) {
        headers.insert(CLIENT_CERT_HEADER, v);
    }
}

fn access_log(peer_ip: Option<IpAddr>, method: &str, path: &str, host: &str, status: u16, start: Instant) {
    if access_log_enabled() {
        info!(
            target: "portus_dataplane::access",
            "{} {} {} {} {} {:.3}s",
            peer_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
            method,
            path,
            host,
            status,
            start.elapsed().as_secs_f64()
        );
    }
}

/// Connection-phase failures (dial, TLS) are distinguished from failures of
/// an established exchange so retries and outlier ejection only fire when
/// the backend never answered.
fn classify(err: &BoxError) -> AttemptError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err.as_ref());
    while let Some(e) = cur {
        if let Some(ce) = e.downcast_ref::<ConnectionError>() {
            return match ce.domain() {
                ConnectionErrorDomain::Transport | ConnectionErrorDomain::Application => AttemptError::Connect(ce.to_string()),
                _ => AttemptError::Exchange(ce.to_string()),
            };
        }
        if e.downcast_ref::<tokio::time::error::Elapsed>().is_some() {
            return AttemptError::Timeout;
        }
        if e.downcast_ref::<rama::http::body::util::LengthLimitError>().is_some() {
            return AttemptError::BodyTooLarge;
        }
        cur = e.source();
    }
    AttemptError::Exchange(err.to_string())
}

/// An MCP server's `tools/list` answer cut to the tools `caller` may call.
/// It is read whole (JSON or SSE, at most `MEMBER_REPLY_MAX`, within
/// `deadline`); one that cannot be read becomes a JSON-RPC error, never the
/// unfiltered list. A non-2xx answer lists no tools and passes as it is.
async fn callable_tools_only(response: Response, caller: &KeyInfo, id: Option<&str>, deadline: Duration) -> Response {
    if !response.status().is_success() {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let content_type = parts.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let cut = match tokio::time::timeout(deadline, body.limited(MEMBER_REPLY_MAX).collect()).await {
        Ok(Ok(read)) => callable_tools_reply(&content_type, &read.to_bytes(), caller).ok_or("it is not a JSON-RPC tools/list result"),
        Ok(Err(_)) => Err("it is over 4 MiB or broke off"),
        Err(_) => Err("it did not arrive in time"),
    };
    match cut {
        Ok(json) => {
            parts.headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            parts.headers.remove(TRANSFER_ENCODING);
            parts.headers.remove(CONTENT_ENCODING);
            parts.headers.insert(CONTENT_LENGTH, HeaderValue::from(json.len()));
            Response::from_parts(parts, Body::from(json))
        }
        Err(why) => {
            warn!("an MCP server's tools/list answer was not passed on: {why}");
            let message = format!("the MCP server's tools/list answer could not be checked against this caller's tools ({why}), so it is not passed on");
            reply_response(Reply::json(200, mcp_error_body(id, CODE_INTERNAL, &message)))
        }
    }
}

pub(super) fn reply_response(reply: Reply) -> Response {
    let mut resp = Response::new(Body::new(Full::new(reply.body)));
    *resp.status_mut() = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in &reply.headers {
        if let (Some(n), Some(v)) = (rama_name(name), rama_value(value)) {
            resp.headers_mut().insert(n, v);
        }
    }
    if !reply.keepalive {
        resp.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

pub(super) fn status_response(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

/// The process's one `ProxyMetrics` for tests: its metrics register globally, once.
#[cfg(test)]
pub(super) fn test_metrics() -> Arc<ProxyMetrics> {
    static METRICS: std::sync::OnceLock<Arc<ProxyMetrics>> = std::sync::OnceLock::new();
    Arc::clone(METRICS.get_or_init(|| Arc::new(ProxyMetrics::new())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forwarded(headers: &mut HeaderMap, peer: Option<&str>, tls: bool) {
        set_forwarded_headers(headers, peer.map(|p| p.parse().unwrap()), tls);
    }

    /// Issue #7: on an HTTPS listener the backend saw no X-Forwarded-Proto,
    /// so apps built `http://` links for HTTPS clients.
    #[test]
    fn the_backend_learns_the_client_s_scheme_host_and_address() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("broker.example.test"));
        forwarded(&mut headers, Some("192.0.2.7"), true);
        let get = |h: &HeaderMap, n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(String::from);
        assert_eq!(get(&headers, "x-forwarded-proto").as_deref(), Some("https"));
        assert_eq!(get(&headers, "x-forwarded-host").as_deref(), Some("broker.example.test"));
        assert_eq!(get(&headers, "x-forwarded-for").as_deref(), Some("192.0.2.7"));
        assert_eq!(get(&headers, "x-real-ip").as_deref(), Some("192.0.2.7"));

        let mut plain = HeaderMap::new();
        plain.insert(HOST, HeaderValue::from_static("web.test:8080"));
        forwarded(&mut plain, None, false);
        assert_eq!(get(&plain, "x-forwarded-proto").as_deref(), Some("http"));
        assert_eq!(get(&plain, "x-forwarded-host").as_deref(), Some("web.test:8080"), "the port the client used stays");
        assert!(plain.get("x-forwarded-for").is_none(), "no peer, no address");
    }

    #[test]
    fn a_client_cannot_claim_https_or_another_host_but_its_forwarded_for_chain_is_kept() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("web.test"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert("x-forwarded-host", HeaderValue::from_static("bank.example"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("10.9.9.9"));
        forwarded(&mut headers, Some("192.0.2.7"), false);
        assert_eq!(headers.get_all("x-forwarded-proto").iter().collect::<Vec<_>>(), [HeaderValue::from_static("http")]);
        assert_eq!(headers.get_all("x-forwarded-host").iter().collect::<Vec<_>>(), [HeaderValue::from_static("web.test")]);
        assert_eq!(headers.get("x-forwarded-for").unwrap(), "10.9.9.9, 192.0.2.7");
    }

    #[test]
    fn the_client_certificate_header_comes_only_from_the_connection() {
        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_CERT_HEADER, HeaderValue::from_static("forged"));
        set_client_cert_header(&mut headers, None);
        assert!(headers.get(CLIENT_CERT_HEADER).is_none(), "a client's own value is dropped");
        headers.append(CLIENT_CERT_HEADER, HeaderValue::from_static("forged"));
        headers.append(CLIENT_CERT_HEADER, HeaderValue::from_static("forged-too"));
        set_client_cert_header(&mut headers, Some("real"));
        assert_eq!(headers.get_all(CLIENT_CERT_HEADER).iter().collect::<Vec<_>>(), [HeaderValue::from_static("real")]);
    }

    #[tokio::test]
    async fn a_body_over_the_route_limit_is_classified_as_too_large_wherever_it_sits_in_the_chain() {
        let over = Body::new(Full::new(Bytes::from_static(b"0123456789"))).limited(4);
        let direct: BoxError = Box::new(over.collect().await.expect_err("the limited body errors"));
        assert_eq!(classify(&direct), AttemptError::BodyTooLarge);
        #[derive(Debug)]
        struct Wrapped(BoxError);
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "sending request body")
            }
        }
        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0.as_ref())
            }
        }
        let inner: BoxError = Box::new(Body::new(Full::new(Bytes::from_static(b"0123456789"))).limited(4).collect().await.err().unwrap());
        let nested: BoxError = Box::new(Wrapped(inner));
        assert_eq!(classify(&nested), AttemptError::BodyTooLarge);
        let other: BoxError = "connection reset".into();
        assert!(matches!(classify(&other), AttemptError::Exchange(_)));
    }

    /// The auth.jwt gate as a client meets it: a ProxyService over a
    /// JWT-only MCP route, a ledger and a backend that answers 200.
    mod jwt_gate {
        use super::*;
        use portus_dataplane_core::config_receiver::{apply_config, ProxyState};
        use portus_types::{AiJwt, BackendEndpoint, BackendGroup, CompiledConfig, IssuerKeys, PathRule, RouteConfig};
        use rama::http::header::{CONTENT_TYPE, WWW_AUTHENTICATE};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const ISSUER: &str = "https://login.example.com";
        const TOOLS_HOST: &str = "tools.example.com";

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

        /// The signing key and the JWKS the issuer publishes for it.
        fn issuer_keys() -> (jsonwebtoken::EncodingKey, String) {
            let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key");
            let raw = pair.public_key_raw();
            let jwks = format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"k1","alg":"ES256","use":"sig","x":"{}","y":"{}"}}]}}"#,
                base64url(&raw[1..33]),
                base64url(&raw[33..65])
            );
            (jsonwebtoken::EncodingKey::from_ec_der(&pair.serialize_der()), jwks)
        }

        fn token(key: &jsonwebtoken::EncodingKey, scope: &str) -> String {
            token_for(key, scope, "https://tools.example.com")
        }

        fn token_for(key: &jsonwebtoken::EncodingKey, scope: &str, aud: &str) -> String {
            let mut claims = serde_json::json!({"iss": ISSUER, "sub": "alice", "exp": unix_now() + 600, "groups": ["eng"], "scope": scope});
            if !aud.is_empty() {
                claims["aud"] = aud.into();
            }
            sign(key, &claims)
        }

        fn sign(key: &jsonwebtoken::EncodingKey, claims: &serde_json::Value) -> String {
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
            header.kid = Some("k1".into());
            jsonwebtoken::encode(&header, claims, key).expect("sign")
        }

        /// A backend that answers every request with 200 and a JSON body.
        async fn backend() -> u16 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                while let Ok((mut conn, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 16 * 1024];
                        let _ = conn.read(&mut buf).await;
                        let _ = conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await;
                    });
                }
            });
            port
        }

        fn metrics() -> Arc<ProxyMetrics> {
            super::super::test_metrics()
        }

        /// One proxy and the state its config is applied to, so a test can
        /// change the config under the same proxy (and its token cache).
        struct Gate {
            proxy: ProxyService,
            state: ProxyState,
            port: u16,
        }

        impl Gate {
            async fn new() -> Self {
                let state = ProxyState {
                    snapshot: Default::default(),
                    lbs: Default::default(),
                    l4_config: Default::default(),
                    tls_cert: Default::default(),
                    tls_cert_notify: Default::default(),
                    health_check_min_interval: Default::default(),
                };
                let outliers = Arc::new(Outliers::new(Default::default()));
                let ledger = LedgerReporter::start("http://127.0.0.1:1".into());
                let proxy = ProxyService::new(Arc::clone(&state.snapshot), metrics(), outliers, Upstream::new(rama::rt::Executor::default()), Some(ledger));
                Self { proxy, state, port: backend().await }
            }

            /// Serve one MCP route per `(host, auth.jwt)`, with `jwks` as the issuer's keys (None: no keys).
            fn apply(&self, routes: &[(&str, AiJwt)], jwks: Option<&str>) {
                let port = u32::from(self.port);
                apply_config(
                    CompiledConfig {
                        routes: routes
                            .iter()
                            .map(|(host, jwt)| RouteConfig {
                                host: host.to_string(),
                                paths: vec![PathRule { path: "/".into(), match_type: "Prefix".into() }],
                                service_name: "tools".into(),
                                port,
                                ai_dialect: "mcp".into(),
                                ai_provider: "tools".into(),
                                ai_jwt: Some(jwt.clone()),
                                ..Default::default()
                            })
                            .collect(),
                        backends: vec![BackendGroup {
                            service_name: "tools".into(),
                            port,
                            endpoints: vec![BackendEndpoint { address: "127.0.0.1".into(), port }],
                            health_check: None,
                            backend_tls: None,
                        }],
                        issuer_keys: jwks.map(|j| IssuerKeys { issuer: ISSUER.into(), key_set: ISSUER.into(), jwks_json: j.to_string(), ..Default::default() }).into_iter().collect(),
                        ..Default::default()
                    },
                    &self.state,
                );
            }
        }

        /// A proxy serving one MCP route whose auth names only `jwt`.
        async fn serving(jwt: AiJwt, jwks: String) -> ProxyService {
            let gate = Gate::new().await;
            gate.apply(&[(TOOLS_HOST, jwt)], Some(&jwks));
            gate.proxy
        }

        fn policy(issuer: &str) -> AiJwt {
            AiJwt { issuer: issuer.into(), key_set: issuer.into(), audience: "https://tools.example.com".into(), tenant_claim: "groups".into(), groups_claim: "groups".into(), tools_claim: "scope".into(), ..Default::default() }
        }

        async fn call(proxy: &ProxyService, bearer: Option<&str>, body: &str) -> (u16, Option<String>, String) {
            call_on(proxy, TOOLS_HOST, bearer, body).await
        }

        async fn call_on(proxy: &ProxyService, host: &'static str, bearer: Option<&str>, body: &str) -> (u16, Option<String>, String) {
            let mut req = Request::new(Body::from(body.to_string()));
            req.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
            send(proxy, host, bearer, req).await
        }

        /// The body in two frames and no Content-Length, as HTTP/2 may send it.
        async fn call_streamed(proxy: &ProxyService, bearer: Option<&str>, body: &str) -> (u16, Option<String>, String) {
            let (a, b) = body.split_at(body.len() / 2);
            let frames: Vec<Result<Bytes, BoxError>> = vec![Ok(Bytes::copy_from_slice(a.as_bytes())), Ok(Bytes::copy_from_slice(b.as_bytes()))];
            send(proxy, TOOLS_HOST, bearer, Request::new(Body::from_stream(futures::stream::iter(frames)))).await
        }

        async fn send(proxy: &ProxyService, host: &'static str, bearer: Option<&str>, mut req: Request) -> (u16, Option<String>, String) {
            *req.method_mut() = Method::POST;
            *req.uri_mut() = "/mcp".parse().expect("uri");
            req.headers_mut().insert(HOST, HeaderValue::from_static(host));
            req.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if let Some(t) = bearer {
                req.headers_mut().insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {t}")).expect("header"));
            }
            let resp = proxy.handle(req).await;
            let status = resp.status().as_u16();
            let challenge = resp.headers().get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()).map(str::to_string);
            let body = resp.into_body().collect().await.expect("body").to_bytes();
            (status, challenge, String::from_utf8_lossy(&body).into_owned())
        }

        const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;

        #[tokio::test]
        async fn a_jwt_only_route_refuses_a_request_without_a_token_and_passes_a_valid_one() {
            let (key, jwks) = issuer_keys();
            let proxy = serving(policy(ISSUER), jwks.clone()).await;

            let (status, challenge, body) = call(&proxy, None, INITIALIZE).await;
            assert_eq!(status, 401, "{body}");
            assert!(challenge.is_some_and(|c| c.starts_with("Bearer ")), "a 401 on an auth.jwt route carries WWW-Authenticate");
            let message = serde_json::from_str::<serde_json::Value>(&body).expect("json")["error"]["message"].as_str().map(str::to_string);
            assert_eq!(message.as_deref(), Some("invalid or missing bearer token: this route accepts a JWT from its auth.jwt issuer as Authorization: Bearer"));

            let (status, _, body) = call(&proxy, Some("portus_sk_0123456789abcdef0123456789abcdef01234567"), INITIALIZE).await;
            assert_eq!(status, 401, "a Portus key on a JWT-only route is no credential: {body}");

            let (status, challenge, body) = call(&proxy, Some(&token(&key, "openid")), INITIALIZE).await;
            assert_eq!((status, challenge, body.as_str()), (200, None, "{}"), "a valid token reaches the backend");

            // An auth.jwt that failed validation compiles to no issuer: the same token is refused.
            let refusing = serving(policy(""), jwks).await;
            assert_eq!(call(&refusing, Some(&token(&key, "openid")), INITIALIZE).await.0, 401);
        }

        #[tokio::test]
        async fn a_tool_outside_the_tokens_tools_claim_is_refused_with_a_body_naming_the_claim() {
            let (key, jwks) = issuer_keys();
            let proxy = serving(policy(ISSUER), jwks).await;
            let t = token(&key, "openid github.read");
            let call_tool = |tool: &str| format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{tool}","arguments":{{}}}}}}"#);
            assert_eq!(call(&proxy, Some(&t), &call_tool("github.read")).await.0, 200, "a granted tool passes");
            let (status, challenge, body) = call(&proxy, Some(&t), &call_tool("shell.run")).await;
            // 403 with a step-up challenge: the tools claim is scope, so a token with more scope could call it.
            assert_eq!(status, 403);
            assert!(challenge.is_some_and(|c| c.contains("insufficient_scope")));
            assert_eq!(body, r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32002,"message":"tool shell.run is not granted to this token: claim \"scope\" (auth.jwt.toolsClaim) holds [openid, github.read]"}}"#);
        }

        /// R-64: an MCP body the server could read differently from the
        /// gateway's tool check is refused before it reaches the server.
        #[tokio::test]
        async fn an_mcp_body_a_server_could_read_differently_is_refused() {
            let (key, jwks) = issuer_keys();
            let proxy = serving(policy(ISSUER), jwks).await;
            let t = token(&key, "openid echo");
            for (body, want) in [
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#, 200),
                (INITIALIZE, 200),
                (r#"[{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"shell"}}]"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"shell"}"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"me\u0074hod":"tools/call","params":{"name":"shell"}}"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{"name":"shell"},"method":"tools/call"}"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","id":8,"params":{"name":"echo"}}"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo"},"params":{"name":"shell"}}"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","name":"shell"}}"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo"}}{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"shell"}}"#, 400),
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo"}} x"#, 400),
                // Without Content-Length (HTTP/2) the body is still read.
                (r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"shell","arguments":{}}}"#, 403),
            ] {
                let (status, _, reply) = call(&proxy, Some(&t), body).await;
                assert_eq!(status, want, "{body}: {reply}");
                assert_eq!(call_streamed(&proxy, Some(&t), body).await.0, want, "no Content-Length: {body}");
                if want == 400 {
                    assert!(!reply.contains("batch") || body.starts_with('['), "the message names the problem: {body}: {reply}");
                }
                if want == 400 {
                    let v: serde_json::Value = serde_json::from_str(&reply).expect("json");
                    assert_eq!((v["id"].is_null(), v["error"]["code"].as_i64()), (true, Some(-32600)), "{reply}");
                    assert!(v["error"]["message"].as_str().is_some_and(|m| m.starts_with("the request body cannot be read unambiguously: ")), "{reply}");
                }
            }
            // A content-encoded body is refused by name, even one that reads as JSON.
            let echo = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;
            let mut req = Request::new(Body::from(echo));
            req.headers_mut().insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            let (status, _, reply) = send(&proxy, TOOLS_HOST, Some(&t), req).await;
            assert_eq!(status, 400, "{reply}");
            assert!(reply.contains("the body is content-encoded (gzip); send MCP requests uncompressed"), "{reply}");
        }

        /// A tools/call whose params.name cannot be read is refused 403 on a
        /// JWT route, in words for a token; the tool name is found past any
        /// size of arguments.
        #[tokio::test]
        async fn a_jwt_route_refuses_a_tools_call_without_a_readable_name_and_finds_it_past_big_arguments() {
            let (key, jwks) = issuer_keys();
            let proxy = serving(policy(ISSUER), jwks).await;
            let t = token(&key, "openid echo");
            for params in [r#"{"name":7}"#, r#"{"arguments":{}}"#, r#"["echo"]"#] {
                let body = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{params}}}"#);
                let (status, _, reply) = call(&proxy, Some(&t), &body).await;
                assert_eq!(status, 403, "{params}: {reply}");
                assert_eq!(reply, format!(r#"{{"jsonrpc":"2.0","id":7,"error":{{"code":-32002,"message":"{UNNAMED_TOOL_REFUSAL}"}}}}"#), "{params}");
            }
            let blob = "z".repeat(1 << 20);
            let big = |tool: &str| format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"arguments":{{"blob":"{blob}"}},"name":"{tool}"}}}}"#);
            assert_eq!(call(&proxy, Some(&t), &big("shell")).await.0, 403, "1 MiB of arguments, then a forbidden name");
            assert_eq!(call(&proxy, Some(&t), &big("echo")).await.0, 200, "1 MiB of arguments, then a granted name");
        }

        /// R-64 holds on a federated route too: it forwards the body of
        /// everything but tools/call to its members whole.
        #[tokio::test]
        async fn a_federated_route_refuses_a_body_a_member_could_read_differently() {
            let (key, jwks) = issuer_keys();
            let gate = Gate::new().await;
            let port = u32::from(gate.port);
            apply_config(
                CompiledConfig {
                    routes: vec![RouteConfig {
                        host: TOOLS_HOST.into(),
                        paths: vec![PathRule { path: "/".into(), match_type: "Prefix".into() }],
                        service_name: "tools".into(),
                        port,
                        ai_dialect: "mcp".into(),
                        ai_provider: "apps/fed".into(),
                        ai_federation: "apps/fed".into(),
                        ai_jwt: Some(policy(ISSUER)),
                        ..Default::default()
                    }],
                    backends: vec![BackendGroup { service_name: "tools".into(), port, endpoints: vec![BackendEndpoint { address: "127.0.0.1".into(), port }], health_check: None, backend_tls: None }],
                    mcp_federations: vec![portus_types::McpFederation {
                        name: "apps/fed".into(),
                        members: vec![portus_types::McpMember { name: "a".into(), service_name: "tools".into(), port, host: "tools".into(), path: "/mcp".into(), ..Default::default() }],
                    }],
                    issuer_keys: vec![IssuerKeys { issuer: ISSUER.into(), key_set: ISSUER.into(), jwks_json: jwks, ..Default::default() }],
                    ..Default::default()
                },
                &gate.state,
            );
            let t = token(&key, "openid a.echo");
            let list = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
            assert_eq!(call(&gate.proxy, Some(&t), list).await.0, 200, "a well-formed tools/list is answered");
            for body in [
                r#"[{"jsonrpc":"2.0","id":7,"method":"tools/list"}]"#,
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","method":"notifications/x"}"#,
                r#"{"jsonrpc":"2.0","id":7,"method":"initialize","params":{}} {"x":1}"#,
            ] {
                let (status, _, reply) = call(&gate.proxy, Some(&t), body).await;
                assert_eq!(status, 400, "{body}: {reply}");
                assert!(reply.contains("-32600"), "{reply}");
            }
        }

        /// Every MCP tool refusal is a 403 carrying the JSON-RPC error,
        /// whichever credential was refused and whether or not a step-up
        /// could help.
        #[tokio::test]
        async fn every_mcp_tool_refusal_is_a_403_with_the_json_rpc_error() {
            const KEYS: &str = "keys.example.com";
            const CLAIM: &str = "claim.example.com";
            let (key, jwks) = issuer_keys();
            let gate = Gate::new().await;
            // Two JWT routes (tools from scope, tools from a `tools` claim) and
            // an API-key route, with a key allowed only echo.
            let port = u32::from(gate.port);
            apply_config(
                CompiledConfig {
                    routes: [(TOOLS_HOST, Some(policy(ISSUER)), false), (CLAIM, Some(AiJwt { tools_claim: "tools".into(), ..policy(ISSUER) }), false), (KEYS, None, true)]
                        .into_iter()
                        .map(|(host, jwt, api_keys)| RouteConfig {
                            host: host.to_string(),
                            paths: vec![PathRule { path: "/".into(), match_type: "Prefix".into() }],
                            service_name: "tools".into(),
                            port,
                            ai_dialect: "mcp".into(),
                            ai_provider: "tools".into(),
                            ai_jwt: jwt,
                            ai_api_keys: api_keys,
                            ..Default::default()
                        })
                        .collect(),
                    backends: vec![BackendGroup { service_name: "tools".into(), port, endpoints: vec![BackendEndpoint { address: "127.0.0.1".into(), port }], health_check: None, backend_tls: None }],
                    issuer_keys: vec![IssuerKeys { issuer: ISSUER.into(), key_set: ISSUER.into(), jwks_json: jwks, ..Default::default() }],
                    ..Default::default()
                },
                &gate.state,
            );
            use portus_dataplane_core::ai::keys::{hash_key, KeySet};
            use portus_types::proto::portus::ledger::v1::{KeyEntry, KeySnapshot};
            const ECHO_KEY: &str = "portus_sk_echo0000000000000000000000000000000000";
            let entry = KeyEntry { id: 9, hash_sha256: hash_key(ECHO_KEY).to_vec(), tenant: "t".into(), name: "echo-only".into(), allowed_tools: vec!["echo".into()], ..Default::default() };
            gate.proxy.ledger.as_ref().expect("ledger").keys.store(Arc::new(KeySet::from_snapshot(&KeySnapshot { version: 1, keys: vec![entry] })));

            let claims = |extra: serde_json::Value| {
                let mut c = serde_json::json!({"iss": ISSUER, "aud": "https://tools.example.com", "sub": "alice", "exp": unix_now() + 600, "groups": ["eng"], "scope": "openid echo", "tools": ["echo"]});
                c.as_object_mut().expect("object").extend(extra.as_object().expect("object").clone());
                sign(&key, &c)
            };
            let user = claims(serde_json::json!({}));
            let agent = claims(serde_json::json!({"agent_tools": ["other"], "act": {"sub": "agent:apps/helper"}}));
            let call_tool = |tool: &str| format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{tool}","arguments":{{}}}}}}"#);
            let unnamed = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":7}}"#.to_string();
            for (case, host, credential, body, want) in [
                ("API key: granted", KEYS, ECHO_KEY, call_tool("echo"), 200),
                ("API key: other tool", KEYS, ECHO_KEY, call_tool("shell"), 403),
                ("API key: no readable name", KEYS, ECHO_KEY, unnamed.clone(), 403),
                ("JWT scope: granted", TOOLS_HOST, user.as_str(), call_tool("echo"), 200),
                ("JWT scope: other tool (step-up)", TOOLS_HOST, user.as_str(), call_tool("shell"), 403),
                ("JWT scope: no readable name", TOOLS_HOST, user.as_str(), unnamed.clone(), 403),
                ("JWT toolsClaim tools: other tool", CLAIM, user.as_str(), call_tool("shell"), 403),
                ("Agent ceiling: echo outside agent_tools", TOOLS_HOST, agent.as_str(), call_tool("echo"), 403),
            ] {
                let (status, _, reply) = call_on(&gate.proxy, host, Some(credential), &body).await;
                assert_eq!(status, want, "{case}: {reply}");
                if want == 403 {
                    let v: serde_json::Value = serde_json::from_str(&reply).unwrap_or_else(|e| panic!("{case}: {e}: {reply}"));
                    assert_eq!((v["id"].as_i64(), v["error"]["code"].as_i64()), (Some(7), Some(-32002)), "{case}: {reply}");
                }
            }
        }

        /// An MCP server that answers every request with `body`.
        async fn tools_backend(content_type: &'static str, body: &'static str) -> u16 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                while let Ok((mut conn, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 16 * 1024];
                        let _ = conn.read(&mut buf).await;
                        let head = format!("HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\nmcp-session-id: s-1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                        let _ = conn.write_all(head.as_bytes()).await;
                        let _ = conn.write_all(body.as_bytes()).await;
                    });
                }
            });
            port
        }

        /// A caller limited to some tools sees only those in tools/list, on a
        /// plain route (JSON or SSE answer) and a federated one; a caller
        /// allowed any tool, and a route without auth, see the server's
        /// answer as it was; an answer that cannot be read is never passed on.
        #[tokio::test]
        async fn a_tools_list_shows_a_limited_caller_only_the_tools_it_may_call() {
            const LISTED: &str = r#"{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"echo"},{"name":"shell"}],"nextCursor":"p2"}}"#;
            const SSE: &str = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[{\"name\":\"echo\"},{\"name\":\"shell\"}]}}\n\n";
            let json = u32::from(tools_backend("application/json", LISTED).await);
            let sse = u32::from(tools_backend("text/event-stream", SSE).await);
            let gate = Gate::new().await;
            let broken = u32::from(gate.port);
            // (host, backend port, keys required, federated)
            let routes = [("plain.example.com", json, true, false), ("sse.example.com", sse, true, false), ("broken.example.com", broken, true, false), ("open.example.com", json, false, false), ("fed.example.com", json, true, true)];
            apply_config(
                CompiledConfig {
                    routes: routes
                        .iter()
                        .map(|(host, port, api_keys, federated)| RouteConfig {
                            host: host.to_string(),
                            paths: vec![PathRule { path: "/".into(), match_type: "Prefix".into() }],
                            service_name: format!("tools-{port}"),
                            port: *port,
                            ai_dialect: "mcp".into(),
                            ai_provider: "apps/tools".into(),
                            ai_api_keys: *api_keys,
                            ai_federation: if *federated { "apps/fed".into() } else { String::new() },
                            ..Default::default()
                        })
                        .collect(),
                    backends: [json, sse, broken]
                        .iter()
                        .map(|port| BackendGroup { service_name: format!("tools-{port}"), port: *port, endpoints: vec![BackendEndpoint { address: "127.0.0.1".into(), port: *port }], health_check: None, backend_tls: None })
                        .collect(),
                    mcp_federations: vec![portus_types::McpFederation {
                        name: "apps/fed".into(),
                        members: vec![portus_types::McpMember { name: "a".into(), service_name: format!("tools-{json}"), port: json, host: "tools".into(), path: "/mcp".into(), ..Default::default() }],
                    }],
                    ..Default::default()
                },
                &gate.state,
            );
            use portus_dataplane_core::ai::keys::{hash_key, KeySet};
            use portus_types::proto::portus::ledger::v1::{KeyEntry, KeySnapshot};
            const ECHO: &str = "portus_sk_echo0000000000000000000000000000000000";
            const ANY: &str = "portus_sk_any00000000000000000000000000000000000";
            const FED: &str = "portus_sk_fed00000000000000000000000000000000000";
            let entry = |id, key: &str, tools: &[&str]| KeyEntry { id, hash_sha256: hash_key(key).to_vec(), tenant: "t".into(), name: key.into(), allowed_tools: tools.iter().map(|t| t.to_string()).collect(), ..Default::default() };
            let keys = vec![entry(1, ECHO, &["echo"]), entry(2, ANY, &["*"]), entry(3, FED, &["a.shell"])];
            gate.proxy.ledger.as_ref().expect("ledger").keys.store(Arc::new(KeySet::from_snapshot(&KeySnapshot { version: 1, keys })));

            let list = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
            let names = |reply: &str| -> Vec<String> {
                let v: serde_json::Value = serde_json::from_str(reply).unwrap_or_else(|e| panic!("{e}: {reply}"));
                v["result"]["tools"].as_array().unwrap_or_else(|| panic!("no tools: {reply}")).iter().map(|t| t["name"].as_str().unwrap_or_default().to_string()).collect()
            };
            for (case, host, credential, want) in [
                ("JSON answer, limited key", "plain.example.com", Some(ECHO), vec!["echo"]),
                ("SSE answer, limited key", "sse.example.com", Some(ECHO), vec!["echo"]),
                ("federation, limited key", "fed.example.com", Some(FED), vec!["a.shell"]),
                ("federation, any tool", "fed.example.com", Some(ANY), vec!["a.echo", "a.shell"]),
            ] {
                let (status, _, reply) = call_on(&gate.proxy, host, credential, list).await;
                assert_eq!((status, names(&reply)), (200, want.iter().map(|s| s.to_string()).collect()), "{case}: {reply}");
            }
            assert_eq!(call_on(&gate.proxy, "plain.example.com", Some(ANY), list).await, (200, None, LISTED.to_string()), "any tool: the answer as it was");
            assert_eq!(call_on(&gate.proxy, "sse.example.com", Some(ANY), list).await, (200, None, SSE.to_string()), "any tool: the SSE stream as it was");
            assert_eq!(call_on(&gate.proxy, "open.example.com", None, list).await, (200, None, LISTED.to_string()), "no auth: the answer as it was");
            let (status, _, reply) = call_on(&gate.proxy, "broken.example.com", Some(ECHO), list).await;
            let v: serde_json::Value = serde_json::from_str(&reply).unwrap_or_else(|e| panic!("{e}: {reply}"));
            assert_eq!((status, v["id"].as_i64(), v["error"]["code"].as_i64()), (200, Some(7), Some(-32603)), "an unreadable answer is not passed on: {reply}");
            assert!(v.get("result").is_none(), "{reply}");
        }

        /// R-11: an AIRoute refuses a token naming no audience or another
        /// one, and a route compiled without an audience accepts no token.
        #[tokio::test]
        async fn an_ai_route_refuses_a_token_without_its_audience() {
            const WITH: &str = "with-aud.example.com";
            const WITHOUT: &str = "without-aud.example.com";
            let (key, jwks) = issuer_keys();
            let gate = Gate::new().await;
            gate.apply(&[(WITH, AiJwt { audience: "https://a".into(), ..policy(ISSUER) }), (WITHOUT, AiJwt { audience: String::new(), ..policy(ISSUER) })], Some(&jwks));
            assert_eq!(call_on(&gate.proxy, WITH, Some(&token_for(&key, "openid", "")), INITIALIZE).await.0, 401, "the token names no audience");
            assert_eq!(call_on(&gate.proxy, WITH, Some(&token_for(&key, "openid", "https://b")), INITIALIZE).await.0, 401, "another audience");
            assert_eq!(call_on(&gate.proxy, WITH, Some(&token_for(&key, "openid", "https://a")), INITIALIZE).await.0, 200);
            assert_eq!(call_on(&gate.proxy, WITHOUT, Some(&token_for(&key, "openid", "")), INITIALIZE).await.0, 401, "no audience configured: nothing passes");
            assert_eq!(call_on(&gate.proxy, WITHOUT, Some(&token_for(&key, "openid", "https://a")), INITIALIZE).await.0, 401);
        }

        /// A token verified once is reused only by a route, and a config,
        /// that would verify it the same way: same issuer, audience, keys and
        /// tools policy.
        #[tokio::test]
        async fn a_cached_token_is_not_reused_by_another_route_or_after_the_route_or_its_keys_change() {
            const A: &str = "a.example.com";
            const B: &str = "b.example.com";
            const BROKEN: &str = "broken.example.com";
            let (key, jwks) = issuer_keys();
            let for_aud = |aud: &str| AiJwt { audience: aud.into(), ..policy(ISSUER) };
            let gate = Gate::new().await;
            gate.apply(&[(A, for_aud("https://a")), (B, for_aud("https://b")), (BROKEN, policy(""))], Some(&jwks));
            let t = token_for(&key, "openid", "https://a");
            assert_eq!(call_on(&gate.proxy, A, Some(&t), INITIALIZE).await.0, 200, "verified (and cached) on route A");
            assert_eq!(call_on(&gate.proxy, B, Some(&t), INITIALIZE).await.0, 401, "route B wants another audience");
            assert_eq!(call_on(&gate.proxy, BROKEN, Some(&t), INITIALIZE).await.0, 401, "route with an invalid auth.jwt");
            assert_eq!(call_on(&gate.proxy, A, Some(&t), INITIALIZE).await.0, 200, "still good on A");

            gate.apply(&[(A, for_aud("https://b"))], Some(&jwks));
            assert_eq!(call_on(&gate.proxy, A, Some(&t), INITIALIZE).await.0, 401, "route A's audience changed");

            gate.apply(&[(A, for_aud("https://a"))], Some(&jwks));
            assert_eq!(call_on(&gate.proxy, A, Some(&t), INITIALIZE).await.0, 200, "changed back");
            // The IdentityProvider is deleted: its keys leave the config.
            gate.apply(&[(A, for_aud("https://a"))], None);
            assert_eq!(call_on(&gate.proxy, A, Some(&t), INITIALIZE).await.0, 401, "the issuer's keys are gone");
        }
    }
}
