//! MCP federation on the Rama stack: the fan-out the core's
//! `ai::federation` module describes. One client request becomes one
//! request per member (initialize, notifications, tools/list, DELETE) or
//! one request to the member a tool name points at (tools/call); the
//! client's session id carries every member's session, so any pod serves
//! any request and nothing is kept between them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::join_all;
use log::warn;
use rama::http::body::util::{BodyExt, Full};
use rama::http::{Body, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use rama::net::address::Host;
use rama::net::uri::Uri;
use rama::tls::client::TlsServerName;
use rama::extensions::ExtensionsRef;
use serde_json::Value;

use portus_dataplane_core::ai::federation::{
    decode_sessions, encode_sessions, local_result, merge_initialize, merge_tools_list, response_message, result_of, rewrite_tool_call,
    Federation, Member, CODE_INVALID_PARAMS, CODE_MEMBER_UNAVAILABLE, CODE_METHOD_NOT_FOUND,
};
use portus_dataplane_core::ai::keys::KeyInfo;
use portus_dataplane_core::ai::mcp::{error_body, split_session, tag_session};
use portus_dataplane_core::plan::{Forward, Reply};
use portus_dataplane_core::pool::{endpoint_tag, Pool};
use portus_dataplane_core::router::BodyFields;

use super::client::UpstreamTarget;
use super::proxy::{reply_response, status_response, ProxyService};

/// Largest MCP reply the gateway reads into memory to merge or cut.
pub(super) const MEMBER_REPLY_MAX: usize = 4 * 1024 * 1024;
/// How long one member may take to answer when the route sets no timeout.
const MEMBER_TIMEOUT: Duration = Duration::from_secs(30);
/// Request headers the client sent that members should see too.
const PASSED_HEADERS: &[&str] = &["content-type", "accept", "mcp-protocol-version", "user-agent"];

/// What every member request made for one client request shares.
struct FanOut<'a> {
    lbs: &'a hashbrown::HashMap<(Arc<str>, u16), Arc<Pool>>,
    /// The client's headers that members see too (`PASSED_HEADERS`).
    passed: Vec<(HeaderName, HeaderValue)>,
    /// Each member's bound: the route's timeout, or `MEMBER_TIMEOUT`.
    deadline: Duration,
}

/// One member's reply to a fan-out request.
struct MemberReply {
    /// The session the member (or its endpoint tag) answered with, tagged.
    session: Option<String>,
    message: Option<Value>,
    status: u16,
}

impl ProxyService {
    /// Serve one request on a federated route. `sessions` are the member
    /// sessions from the client's `Mcp-Session-Id`; `fields` the scanned
    /// body fields (`id` is the JSON-RPC id as JSON text); `lister` a caller
    /// limited to some tools, whose `tools/list` lists only those.
    pub(super) async fn federate(
        &self,
        req: Request,
        plan: &Forward,
        fed: &Federation,
        lbs: &hashbrown::HashMap<(Arc<str>, u16), Arc<Pool>>,
        fields: Option<&BodyFields>,
        lister: Option<&KeyInfo>,
    ) -> Response {
        let field = |key: &str| fields.and_then(|f| f.iter().find(|(k, _)| *k == key)).map(|(_, v)| v.as_str());
        let request_id = field("id");
        let deadline = reply_deadline(plan);
        let sessions: Vec<(String, String)> = req
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .and_then(decode_sessions)
            .unwrap_or_default();
        let session_of = |member: &str| sessions.iter().find(|(m, _)| m == member).map(|(_, s)| s.as_str());
        let passed = PASSED_HEADERS
            .iter()
            .filter_map(|n| req.headers().get(*n).map(|v| (HeaderName::from_static(n), v.clone())))
            .collect();
        let fan = FanOut { lbs, passed, deadline };

        match *req.method() {
            Method::GET => {
                // Server-initiated streams across several members are not merged.
                let mut resp = status_response(StatusCode::METHOD_NOT_ALLOWED);
                resp.headers_mut().insert("allow", HeaderValue::from_static("POST, DELETE"));
                return resp;
            }
            Method::DELETE => {
                let ending: Vec<(&Member, &str)> = fed.members.iter().filter_map(|m| Some((m, session_of(&m.name)?))).collect();
                let ended = join_all(ending.iter().map(|(m, sid)| self.member_call(&fan, m, Method::DELETE, Some(sid), Bytes::new()))).await;
                for ((m, _), ended) in ending.iter().zip(ended) {
                    if let Err(e) = ended {
                        warn!("federation {}: member {} session end failed: {e}", fed.id, m.name);
                    }
                }
                return status_response(StatusCode::OK);
            }
            Method::POST => {}
            _ => return status_response(StatusCode::METHOD_NOT_ALLOWED),
        }

        let body = match collect_body(req.into_body(), plan.max_request_body_bytes).await {
            Ok(b) => b,
            Err(status) => return status_response(status),
        };
        let method = field("method").unwrap_or("");
        let id = request_id.unwrap_or("null");

        if method.starts_with("notifications/") {
            let sent = fed.members.iter().map(|m| self.member_call(&fan, m, Method::POST, session_of(&m.name), body.clone()));
            for (m, done) in fed.members.iter().zip(join_all(sent).await) {
                if let Err(e) = done {
                    warn!("federation {}: member {} notification failed: {e}", fed.id, m.name);
                }
            }
            return status_response(StatusCode::ACCEPTED);
        }
        match method {
            "initialize" => {
                let mut sessions_out: Vec<(String, String)> = Vec::with_capacity(fed.members.len());
                let mut results: Vec<(String, Value)> = Vec::with_capacity(fed.members.len());
                let replies = join_all(fed.members.iter().map(|m| self.member_call(&fan, m, Method::POST, None, body.clone()))).await;
                for (m, reply) in fed.members.iter().zip(replies) {
                    match reply {
                        Ok(reply) if reply.message.as_ref().and_then(result_of).is_some() => {
                            if let Some(sid) = reply.session {
                                sessions_out.push((m.name.to_string(), sid));
                            }
                            results.push((m.name.to_string(), reply.message.and_then(|msg| result_of(&msg).cloned()).unwrap_or_default()));
                        }
                        other => {
                            let why = match other {
                                Ok(reply) => format!("answered {} without a result", reply.status),
                                Err(e) => e,
                            };
                            warn!("federation {}: member {} did not initialize: {why}", fed.id, m.name);
                            return reply_response(Reply::json(200, error_body(Some(id), CODE_MEMBER_UNAVAILABLE, &format!("MCP server {} is unavailable: {why}", m.name))));
                        }
                    }
                }
                let refs: Vec<(&str, &Value)> = results.iter().map(|(n, v)| (n.as_str(), v)).collect();
                let mut reply = Reply::json(200, merge_initialize(id, &refs));
                if let Ok(v) = HeaderValue::from_str(&encode_sessions(sessions_out.iter().map(|(m, s)| (m.as_str(), s.as_str())))) {
                    reply = reply.with_header(http::header::HeaderName::from_static("mcp-session-id"), http_value(&v));
                }
                reply_response(reply)
            }
            "tools/list" => {
                let mut results: Vec<(String, Value)> = Vec::with_capacity(fed.members.len());
                let replies = join_all(fed.members.iter().map(|m| self.member_call(&fan, m, Method::POST, session_of(&m.name), body.clone()))).await;
                for (m, reply) in fed.members.iter().zip(replies) {
                    match reply {
                        Ok(reply) => match reply.message.as_ref().and_then(result_of) {
                            Some(r) => results.push((m.name.to_string(), r.clone())),
                            None => warn!("federation {}: member {} answered tools/list with {} and no result; its tools are left out", fed.id, m.name, reply.status),
                        },
                        Err(e) => warn!("federation {}: member {} tools/list failed: {e}; its tools are left out", fed.id, m.name),
                    }
                }
                let refs: Vec<(&str, &Value)> = results.iter().map(|(n, v)| (n.as_str(), v)).collect();
                reply_response(Reply::json(200, merge_tools_list(id, &refs, lister)))
            }
            "tools/call" => {
                let Some((member, tool)) = field("tool").and_then(|t| fed.route_tool(t)) else {
                    let named = field("tool").unwrap_or("(none)");
                    return reply_response(Reply::json(200, error_body(Some(id), CODE_INVALID_PARAMS, &format!("unknown tool {named}: tools are named <server>.<tool>"))));
                };
                let Some(rewritten) = rewrite_tool_call(&body, tool) else {
                    return reply_response(Reply::json(200, error_body(Some(id), CODE_INVALID_PARAMS, "tools/call params could not be read")));
                };
                match self.member_response(&fan, member, Method::POST, session_of(&member.name), Bytes::from(rewritten)).await {
                    Ok((mut resp, _)) => {
                        // The client holds the envelope, never a member's own id.
                        resp.headers_mut().remove("mcp-session-id");
                        resp
                    }
                    Err(e) => {
                        warn!("federation {}: member {} tools/call failed: {e}", fed.id, member.name);
                        reply_response(Reply::json(200, error_body(Some(id), CODE_MEMBER_UNAVAILABLE, &format!("MCP server {} is unavailable", member.name))))
                    }
                }
            }
            other => match local_result(id, other) {
                Some(body) => reply_response(Reply::json(200, body)),
                None => reply_response(Reply::json(200, error_body(Some(id), CODE_METHOD_NOT_FOUND, &format!("method {other} is not served by this federation")))),
            },
        }
    }

    /// One request to a member, its reply read whole and parsed, within the
    /// member's deadline.
    async fn member_call(
        &self,
        fan: &FanOut<'_>,
        member: &Member,
        method: Method,
        session: Option<&str>,
        body: Bytes,
    ) -> Result<MemberReply, String> {
        tokio::time::timeout(fan.deadline, self.member_exchange(fan, member, method, session, body))
            .await
            .map_err(|_| format!("no answer within {:?}", fan.deadline))?
    }

    async fn member_exchange(
        &self,
        fan: &FanOut<'_>,
        member: &Member,
        method: Method,
        session: Option<&str>,
        body: Bytes,
    ) -> Result<MemberReply, String> {
        let (resp, backend) = self.member_response(fan, member, method, session, body).await?;
        let status = resp.status().as_u16();
        let content_type = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        // The member's own session id, tagged with the endpoint that holds it.
        let session_out = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(|id| match split_session(id) {
                (Some(_), _) => id.to_string(),
                (None, _) => tag_session(&endpoint_tag(&backend), id),
            });
        let bytes = resp.into_body().limited(MEMBER_REPLY_MAX).collect().await.map_err(|e| format!("reading the reply: {e}"))?.to_bytes();
        Ok(MemberReply { session: session_out, message: response_message(&content_type, &bytes), status })
    }

    /// One request to a member; the response is handed back as it streams,
    /// with the endpoint that answered.
    async fn member_response(
        &self,
        fan: &FanOut<'_>,
        member: &Member,
        method: Method,
        session: Option<&str>,
        body: Bytes,
    ) -> Result<(Response, SocketAddr), String> {
        // Never call a member without its credential.
        if let Some(why) = &member.unavailable {
            return Err(why.to_string());
        }
        let pool = fan.lbs.get(&(Arc::clone(&member.service_name), member.port)).ok_or_else(|| format!("no pool for {}:{}", member.service_name, member.port))?;
        // A session pins its member endpoint by the tag in front of the id.
        let (tag, server_id) = match session {
            Some(s) => {
                let (t, id) = split_session(s);
                (t, Some(id))
            }
            None => (None, None),
        };
        let backend = tag.and_then(|t| pool.endpoint_by_tag(t)).or_else(|| pool.select()).ok_or_else(|| format!("{} has no endpoints", member.service_name))?;

        let mut headers = HeaderMap::new();
        for (n, v) in &fan.passed {
            headers.insert(n.clone(), v.clone());
        }
        for (n, v) in &member.headers {
            if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(n.as_str().as_bytes()), HeaderValue::from_bytes(v.as_bytes())) {
                headers.insert(n, v);
            }
        }
        if let Some(id) = server_id
            && let Ok(v) = HeaderValue::from_str(id)
        {
            headers.insert("mcp-session-id", v);
        }
        headers.insert("accept-encoding", HeaderValue::from_static("identity"));
        if method == Method::POST {
            headers.insert("content-length", HeaderValue::from(body.len()));
        }

        let uri: Uri = format!("{}://{backend}{}", if member.tls { "https" } else { "http" }, member.path).parse().map_err(|e| format!("member uri: {e}"))?;
        let mut req = Request::new(Body::new(Full::new(body)));
        *req.method_mut() = method;
        *req.uri_mut() = uri;
        *req.version_mut() = Version::HTTP_11;
        *req.headers_mut() = headers;
        let ext = req.extensions();
        let mut tls_key = 0u64;
        if member.tls {
            if !member.sni.is_empty()
                && let Ok(host) = Host::try_from(member.sni.as_ref())
            {
                ext.insert(TlsServerName(host));
            }
            tls_key = (1u64 << 63) | (fxhash(member.sni.as_bytes()) >> 1);
        }
        let target = UpstreamTarget { addr: backend, tls: member.tls, tls_key, h2: false };
        let resp = self.attempt(req, target, Some(fan.deadline)).await.map_err(|e| format!("{e:?}"))?;
        Ok((resp, backend))
    }
}

/// How long the gateway waits for an MCP reply it reads whole: the route's
/// timeout, or `MEMBER_TIMEOUT`.
pub(super) fn reply_deadline(plan: &Forward) -> Duration {
    plan.request_timeout.or(plan.read_timeout).or(plan.connect_timeout).unwrap_or(MEMBER_TIMEOUT)
}

async fn collect_body(body: Body, limit: u64) -> Result<Bytes, StatusCode> {
    let limited = if limit > 0 { body.limited(usize::try_from(limit).unwrap_or(usize::MAX)) } else { body.limited(8 * 1024 * 1024) };
    limited.collect().await.map(|c| c.to_bytes()).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)
}

fn http_value(v: &HeaderValue) -> http::HeaderValue {
    http::HeaderValue::from_bytes(v.as_bytes()).unwrap_or_else(|_| http::HeaderValue::from_static(""))
}

/// A small stable hash for the TLS connection key.
fn fxhash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use rama::http::body::util::BodyExt;
    use rama::http::Request;
    use rama::rt::Executor;
    use rama::Service;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use portus_dataplane_core::config_receiver::{apply_config, ProxyState};
    use portus_types::{BackendEndpoint, BackendGroup, CompiledConfig, McpFederation, McpMember, PathRule, RouteConfig};

    /// An MCP server answering every request with one tool, `tool`.
    async fn member(tool: &'static str) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"tools":[{{"name":"{tool}"}}]}}}}"#);
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                    let _ = sock.write_all(format!("{head}{body}").as_bytes()).await;
                });
            }
        });
        addr
    }

    /// An MCP server that accepts and never answers.
    async fn stalled() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        addr
    }

    /// A federation route with a 1 s timeout over `members` (name, address).
    /// The route's request timeout, so each member's deadline.
    const MEMBER_DEADLINE: Duration = Duration::from_secs(2);

    fn federated(exec: Executor, members: &[(&str, SocketAddr)]) -> crate::rama::proxy::ProxyService {
        let state = ProxyState {
            snapshot: Default::default(),
            lbs: Default::default(),
            l4_config: Default::default(),
            tls_cert: Default::default(),
            tls_cert_notify: Default::default(),
            health_check_min_interval: Default::default(),
        };
        let group = |(name, addr): &(&str, SocketAddr)| BackendGroup {
            service_name: (*name).into(),
            port: u32::from(addr.port()),
            endpoints: vec![BackendEndpoint { address: "127.0.0.1".into(), port: u32::from(addr.port()) }],
            health_check: None,
            backend_tls: None,
        };
        apply_config(
            CompiledConfig {
                routes: vec![RouteConfig {
                    host: "fed.test".into(),
                    paths: vec![PathRule { path: "/mcp".into(), match_type: "Prefix".into() }],
                    service_name: members[0].0.into(),
                    port: u32::from(members[0].1.port()),
                    ai_dialect: "mcp".into(),
                    ai_provider: "fed".into(),
                    ai_federation: "default/fed".into(),
                    request_timeout_ms: MEMBER_DEADLINE.as_millis() as u64,
                    ..Default::default()
                }],
                backends: members.iter().map(group).collect(),
                mcp_federations: vec![McpFederation {
                    name: "default/fed".into(),
                    members: members
                        .iter()
                        .map(|(name, addr)| McpMember { name: (*name).into(), service_name: (*name).into(), port: u32::from(addr.port()), path: "/mcp".into(), ..Default::default() })
                        .collect(),
                }],
                ..Default::default()
            },
            &state,
        );
        crate::rama::proxy::ProxyService::new(
            std::sync::Arc::clone(&state.snapshot),
            crate::rama::proxy::test_metrics(),
            std::sync::Arc::new(portus_dataplane_core::outlier::Outliers::new(Default::default())),
            crate::rama::client::Upstream::new(exec),
            None,
        )
    }

    /// Two stalled members cost one deadline, not two, and the answering
    /// member's tools still come back.
    #[tokio::test]
    async fn stalled_members_delay_only_their_own_part() {
        let (fast, slow_a, slow_b) = (member("search").await, stalled().await, stalled().await);
        let proxy = federated(Executor::default(), &[("fast", fast), ("slow-a", slow_a), ("slow-b", slow_b)]);
        let rpc = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let list = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "fed.test")
            .header("content-type", "application/json")
            .header("content-length", rpc.len())
            .body(rama::http::Body::from(rpc))
            .unwrap();
        let started = Instant::now();
        let answer = proxy.serve(list).await.unwrap();
        let took = started.elapsed();
        let body = String::from_utf8(answer.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(body.contains("fast.search"), "{body}");
        // In turn would be two deadlines; the margin below that absorbs a loaded host.
        assert!(took >= MEMBER_DEADLINE && took < MEMBER_DEADLINE * 7 / 4, "members were waited on in turn: {took:?}");
    }
}
