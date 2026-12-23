//! Tokens for agents and services: grants that need no browser.
//!
//! - `client_credentials`: a Confidential OIDCClient (by its secret) or an
//!   Agent (by its workload) gets a token for itself.
//! - Token exchange (RFC 8693): an Agent trades a user's token whose
//!   audience is that Agent for one that acts for the user (`act` claim).
//!   It only narrows: scopes within the user's and the Agent's
//!   `delegation.maxScopes`, tools within every Agent's on the way, lifetime
//!   within the user's token. A delegated token whose audience is another
//!   Agent can be exchanged again by that Agent, nesting `act`, up to
//!   `delegation.maxDepth`.
//! - JWT bearer with an Identity Assertion JWT Authorization Grant (ID-JAG):
//!   the upstream vouches that a user lets a client in; that client gets a
//!   token for the user (an Agent's acts for the user, as above).
//!
//! An Agent authenticates with its workload's service-account token as a
//! JWT client assertion (RFC 7523 §2.2): a projected token whose audience is
//! the issuer, checked by the API server ([`crate::workload`]).
//!
//! An Agent with `spiffe_ids` may instead log in with its workload
//! certificate alone (RFC 8705 `tls_client_auth`, by URI SAN): it sends
//! `client_id=<agent id>` over a connection presenting a certificate that
//! chains to the IdentityProvider's workload CAs and names one of its SPIFFE
//! ids.
//!
//! An Agent that connects with a TLS client certificate gets tokens bound to
//! it (RFC 8705 `cnf.x5t#S256`), which data planes accept only over a
//! connection presenting the same certificate. A `certificateBound` Agent
//! must connect with one. [`crate::certs`] says why the data plane's report
//! of the certificate can be trusted for both.

use std::collections::HashMap;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use portus_types::idp::{Agent, Client};
use serde_json::{json, Map, Value};

use crate::config::ProviderRt;
use crate::metrics::METRICS;
use crate::oidc::{groups, has_scope, in_allowed_groups, json_response, now, random_token, server_error, token_error, user_claims, with_sub, App};
use crate::store::Grant;
use crate::workload::Workload;
use crate::jwt;

pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// Who called the token endpoint.
pub enum Caller {
    Client(Client),
    Agent { agent: Agent, workload: Workload },
}

impl Caller {
    pub fn id(&self) -> &str {
        match self {
            Caller::Client(c) => &c.client_id,
            Caller::Agent { agent, .. } => &agent.id,
        }
    }
}

/// An Agent, by the service-account token its workload presents as the
/// client assertion; `client_id`, when sent, picks among several Agents the
/// workload may be.
pub async fn authenticate_workload(app: &App, p: &ProviderRt, headers: &HeaderMap, form: &HashMap<String, String>) -> Result<Caller, Response> {
    let unauthorized = |why: &str| {
        log::info!("{}: workload refused: {why}", p.cfg.key);
        token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed")
    };
    if headers.contains_key(header::AUTHORIZATION) || form.contains_key("client_secret") {
        return Err(token_error(StatusCode::BAD_REQUEST, "invalid_request", "use one client authentication method"));
    }
    if form.get("client_assertion_type").map(String::as_str) != Some(CLIENT_ASSERTION_TYPE) {
        return Err(unauthorized("unsupported client_assertion_type"));
    }
    let Some(assertion) = form.get("client_assertion") else { return Err(unauthorized("no client_assertion")) };
    let mut workload = match app.workloads.review(assertion, &p.cfg.issuer).await {
        Ok(Some(w)) => w,
        Ok(None) => return Err(unauthorized("not a service-account token for this issuer")),
        Err(e) => {
            log::warn!("{}: {e}", p.cfg.key);
            return Err(token_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "workload identity could not be checked; try again"));
        }
    };
    workload.client_cert = crate::certs::presented(headers).map(|c| c.thumbprint);
    let mut candidates = p.cfg.agents.iter().filter(|a| a.service_accounts.contains(&workload.id));
    let agent = match form.get("client_id") {
        Some(id) => candidates.find(|a| &a.id == id),
        None => match (candidates.next(), candidates.next()) {
            (Some(a), None) => Some(a),
            (Some(_), Some(_)) => return Err(unauthorized(&format!("{} is several Agents; name one with client_id", workload.id))),
            _ => None,
        },
    };
    match agent {
        Some(a) if a.certificate_bound && workload.client_cert.is_none() => {
            log::info!("{}: {} refused: its tokens are certificate-bound and the connection presented no client certificate", p.cfg.key, a.id);
            Err(token_error(StatusCode::UNAUTHORIZED, "invalid_client", "this Agent's tokens are bound to a TLS client certificate: connect with one"))
        }
        Some(a) => Ok(Caller::Agent { agent: a.clone(), workload }),
        None => Err(unauthorized(&format!("service account {} is no enabled Agent{}", workload.id, form.get("client_id").map(|c| format!(" {c}")).unwrap_or_default()))),
    }
}

/// An Agent by its workload certificate: `client_id` names it, and the
/// certificate the connection presented must chain to the provider's
/// workload CAs and carry one of the Agent's SPIFFE ids.
pub fn authenticate_certificate(p: &ProviderRt, headers: &HeaderMap, form: &HashMap<String, String>) -> Result<Caller, Response> {
    let unauthorized = |why: &str| {
        log::info!("{}: workload certificate refused: {why}", p.cfg.key);
        token_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed")
    };
    if headers.contains_key(header::AUTHORIZATION) || form.contains_key("client_secret") {
        return Err(token_error(StatusCode::BAD_REQUEST, "invalid_request", "use one client authentication method"));
    }
    let id = form.get("client_id").map(String::as_str).unwrap_or_default();
    let Some(agent) = p.cfg.agents.iter().find(|a| a.id == id) else { return Err(unauthorized(&format!("{id} is no enabled Agent"))) };
    if agent.spiffe_ids.is_empty() {
        return Err(unauthorized(&format!("{id} names no SPIFFE ids: it logs in with a service-account token")));
    }
    let Some(cert) = crate::certs::presented(headers) else { return Err(unauthorized(&format!("{id}: the connection presented no client certificate"))) };
    let Some(roots) = p.workload_roots.as_deref() else { return Err(unauthorized("the IdentityProvider trusts no workload CAs")) };
    let leaf = crate::certs::leaf(roots, &cert).map_err(|e| unauthorized(&format!("{id}: {e}")))?;
    let Some(spiffe) = leaf.spiffe_ids.into_iter().find(|s| agent.spiffe_ids.contains(s)) else {
        return Err(unauthorized(&format!("{id}: the certificate names none of its SPIFFE ids")));
    };
    if let Some(cutoff) = agent.revoked_before.get(&spiffe)
        && leaf.not_before < i64::try_from(*cutoff).unwrap_or(i64::MAX)
    {
        return Err(unauthorized(&format!("{id}: the certificate for {spiffe} was issued before its revocation cut-off")));
    }
    let workload = Workload { id: spiffe, pod: None, client_cert: Some(cert.thumbprint) };
    Ok(Caller::Agent { agent: agent.clone(), workload })
}

/// What one issued token says.
struct Issue<'a> {
    grant: &'a str,
    sub: &'a str,
    client_id: &'a str,
    audience: &'a str,
    scope: String,
    ttl: u64,
    /// For userinfo: the user's claims, or just `sub`.
    user: Value,
    /// `act`, `agent_tools`.
    extra: Map<String, Value>,
    /// Token exchange and JWT bearer answer with `issued_token_type`.
    typed: bool,
    /// For the audit log; a token for a workload that connected with a
    /// client certificate is bound to it.
    workload: Option<&'a Workload>,
}

async fn issue(app: &App, p: &ProviderRt, i: Issue<'_>, now: u64) -> Response {
    let jti = random_token();
    let exp = now + i.ttl;
    let mut claims = json!({ "iss": p.cfg.issuer, "sub": i.sub, "aud": i.audience, "client_id": i.client_id, "iat": now, "exp": exp, "jti": jti });
    if !i.scope.is_empty() {
        claims["scope"] = json!(i.scope);
    }
    // A user's token names them by address too, so data planes and the
    // ledger show who an agent acts for in the terms people use.
    if !i.sub.starts_with("agent:")
        && let Some(email) = i.user.get("email").and_then(Value::as_str).filter(|e| !e.is_empty())
    {
        claims["email"] = json!(email);
    }
    if !i.sub.starts_with("agent:") && has_scope(&i.scope, "groups") {
        claims["groups"] = json!(groups(&i.user));
    }
    for (k, v) in i.extra {
        claims[k] = v;
    }
    let cert = i.workload.and_then(|w| w.client_cert.as_deref());
    if let Some(t) = cert {
        claims["cnf"] = json!({ "x5t#S256": t });
    }
    let token = match jwt::sign(p, "at+jwt", &claims, now) {
        Ok(t) => t,
        Err(e) => return server_error(p, &e.into()),
    };
    let stored = Grant { provider: p.cfg.key.clone(), scope: i.scope.clone(), claims: with_sub(&i.user, i.sub), expires: exp };
    if let Err(e) = app.store.put_grant(&jti, &stored, None).await {
        return server_error(p, &e);
    }
    let chain = act_chain(&claims);
    log::info!(
        "{}: issued {} token sub={} client={} aud={} scope={:?} act={:?} depth={} workload={} pod={} cert={} ttl={}s",
        p.cfg.key,
        i.grant,
        i.sub,
        i.client_id,
        i.audience,
        i.scope,
        chain,
        chain.len(),
        i.workload.map_or("-", |w| w.id.as_str()),
        i.workload.and_then(|w| w.pod.as_deref()).unwrap_or("-"),
        cert.unwrap_or("-"),
        i.ttl,
    );
    METRICS.tokens.inc();
    METRICS.agent_tokens.with_label_values(&[i.grant]).inc();
    let mut response = json!({ "access_token": token, "token_type": "Bearer", "expires_in": i.ttl });
    if !i.scope.is_empty() {
        response["scope"] = json!(i.scope);
    }
    if i.typed {
        response["issued_token_type"] = json!(ACCESS_TOKEN_TYPE);
    }
    json_response(StatusCode::OK, &response)
}

/// The actors in a token's (nested) `act` claim, outermost first.
/// The first Agent in `chain` whose tokens issued at `iat` fall before its
/// revocation cut-off.
pub fn revoked_in_chain<'a>(agents: &[Agent], chain: &'a [String], iat: u64) -> Option<&'a str> {
    chain.iter().map(String::as_str).find(|a| agents.iter().any(|x| x.id == *a && x.tokens_revoked_before().is_some_and(|c| iat < c)))
}

pub fn act_chain(claims: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut act = claims.get("act");
    while let Some(a) = act.filter(|_| out.len() < 16) {
        let Some(sub) = a.get("sub").and_then(Value::as_str) else { break };
        out.push(sub.to_string());
        act = a.get("act");
    }
    out
}

/// Whether tool pattern `p` (exact, or `prefix*`) covers all `q` covers.
fn covers(p: &str, q: &str) -> bool {
    p == q || p.strip_suffix('*').is_some_and(|pre| q.len() > pre.len() && q.starts_with(pre))
}

/// Tools allowed by both lists (`*`: any; empty: none).
pub fn intersect_tools(a: &[String], b: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in a {
        for y in b {
            let narrower = if covers(x, y) {
                y
            } else if covers(y, x) {
                x
            } else {
                continue;
            };
            if !out.contains(narrower) {
                out.push(narrower.clone());
            }
        }
    }
    out
}

/// The tools a subject token allows its next Agent: its `agent_tools`; none
/// when an Agent's token (with `act`, or whose `sub` is an Agent) lacks the
/// claim; any for a user's token, which sets no ceiling.
fn subject_tools(claims: &Value) -> Vec<String> {
    let agents = claims.get("act").is_some() || claims.get("sub").and_then(Value::as_str).is_some_and(|s| s.starts_with("agent:"));
    match claims.get("agent_tools") {
        Some(t) => string_list(Some(t)),
        None if agents => Vec::new(),
        None => vec!["*".to_string()],
    }
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

/// Where the token goes: `resource`, or the Agent's only audience; it must
/// be one of the Agent's audiences.
fn agent_audience<'a>(agent: &'a Agent, form: &'a HashMap<String, String>) -> Result<&'a str, Response> {
    let target = match form.get("resource") {
        Some(r) => r.as_str(),
        None if agent.audiences.len() == 1 => agent.audiences[0].as_str(),
        None => return Err(token_error(StatusCode::BAD_REQUEST, "invalid_target", &format!("resource is required: {} has several audiences ({}); name one", agent.id, agent.audiences.join(", ")))),
    };
    if agent.audiences.iter().any(|a| a == target) {
        Ok(target)
    } else {
        Err(token_error(StatusCode::BAD_REQUEST, "invalid_target", &format!("resource {target} is not one of {}'s audiences ({}): request one of them, or add it to the Agent's spec.audiences", agent.id, agent.audiences.join(", "))))
    }
}

/// Scopes a token without a user may carry: anything but the user ones.
fn service_scope(form: &HashMap<String, String>) -> Result<String, Response> {
    let scope = form.get("scope").cloned().unwrap_or_default();
    if has_scope(&scope, "openid") || has_scope(&scope, "offline_access") {
        return Err(token_error(StatusCode::BAD_REQUEST, "invalid_scope", "openid and offline_access need a user"));
    }
    Ok(scope)
}

/// The scopes of a token acting for a user: what was asked for (or all the
/// user granted), never beyond `granted` (None: no ceiling) nor the Agent's
/// `maxScopes`. A narrower default is fine; an explicit ask beyond either
/// is refused.
fn delegated_scope(requested: Option<&str>, granted: Option<&str>, max: &[String]) -> Result<String, Response> {
    let within = |s: &str| granted.is_none_or(|g| has_scope(g, s)) && (max.is_empty() || max.iter().any(|m| m == s));
    let user_only = |s: &str| s == "openid" || s == "offline_access";
    match requested {
        Some(r) => {
            if let Some(bad) = r.split(' ').find(|s| user_only(s)) {
                return Err(token_error(StatusCode::BAD_REQUEST, "invalid_scope", &format!("scope {bad} is for a user's own login, never a token acting for them")));
            }
            if let Some(bad) = r.split(' ').find(|s| !within(s)) {
                let held = granted.map_or("any scope".to_string(), |g| format!("[{}]", g.split(' ').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ")));
                let ceiling = if max.is_empty() { "no limit".to_string() } else { format!("[{}]", max.join(", ")) };
                return Err(token_error(StatusCode::BAD_REQUEST, "invalid_scope", &format!("scope {bad} is beyond what this token may carry: the subject token grants {held} and the Agent's delegation.maxScopes allows {ceiling}")));
            }
            Ok(r.to_string())
        }
        None => Ok(granted.unwrap_or_default().split(' ').filter(|s| !s.is_empty() && within(s) && !user_only(s)).collect::<Vec<_>>().join(" ")),
    }
}

fn not_delegating(agent: &Agent) -> String {
    format!("{} may not act for users: set delegation.enabled on the Agent (its IdentityProvider's allowedDelegation must admit its namespace)", agent.id)
}

/// The Agent may act for this user.
fn may_delegate<'a>(agent: &'a Agent, user: &Value) -> Result<&'a portus_types::idp::Delegation, Response> {
    let Some(d) = agent.delegation.as_ref() else {
        return Err(token_error(StatusCode::BAD_REQUEST, "unauthorized_client", &not_delegating(agent)));
    };
    let user_groups = groups(user);
    if !d.groups.is_empty() && !user_groups.iter().any(|g| d.groups.iter().any(|a| a == g)) {
        let msg = format!("{} may not act for this user: the user's groups ({}) include none of the Agent's delegation.groups ({})", agent.id, user_groups.join(", "), d.groups.join(", "));
        return Err(token_error(StatusCode::BAD_REQUEST, "invalid_grant", &msg));
    }
    Ok(d)
}

pub async fn client_credentials(app: &App, p: &ProviderRt, form: &HashMap<String, String>, caller: &Caller) -> Response {
    let scope = match service_scope(form) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let now = now();
    match caller {
        Caller::Client(c) if c.secret_sha256.is_none() => token_error(StatusCode::BAD_REQUEST, "unauthorized_client", "client_credentials needs a Confidential client: this OIDCClient's clientType is Public"),
        Caller::Client(c) => {
            let audience = form.get("resource").map_or(c.client_id.as_str(), String::as_str);
            let user = json!({ "sub": c.client_id });
            issue(app, p, Issue { grant: "client_credentials", sub: &c.client_id, client_id: &c.client_id, audience, scope, ttl: p.cfg.access_ttl_secs, user, extra: Map::new(), typed: false, workload: None }, now).await
        }
        Caller::Agent { agent, workload } => {
            let audience = match agent_audience(agent, form) {
                Ok(a) => a,
                Err(r) => return r,
            };
            let extra = Map::from_iter([("agent_tools".to_string(), json!(agent.tools))]);
            let user = json!({ "sub": agent.id });
            issue(app, p, Issue { grant: "client_credentials", sub: &agent.id, client_id: &agent.id, audience, scope, ttl: agent.token_ttl_secs, user, extra, typed: false, workload: Some(workload) }, now).await
        }
    }
}

/// RFC 8693: an Agent trades a token whose audience is that Agent for one
/// that acts for its subject.
pub async fn exchange(app: &App, p: &ProviderRt, form: &HashMap<String, String>, caller: &Caller) -> Response {
    let (agent, workload) = match caller {
        Caller::Agent { agent, workload } => (agent, workload),
        Caller::Client(c) => return handoff(app, p, form, c).await,
    };
    if agent.delegation.is_none() {
        return token_error(StatusCode::BAD_REQUEST, "unauthorized_client", &not_delegating(agent));
    }
    let bad = |why: &str| {
        log::info!("{}: exchange by {} refused: {why}", p.cfg.key, agent.id);
        token_error(StatusCode::BAD_REQUEST, "invalid_grant", why)
    };
    let (Some(subject), Some(ACCESS_TOKEN_TYPE)) = (form.get("subject_token"), form.get("subject_token_type").map(String::as_str)) else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request", "subject_token and subject_token_type (an access token) are required");
    };
    if form.contains_key("actor_token") {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request", "the authenticated Agent is the actor: no actor_token");
    }
    if form.get("requested_token_type").is_some_and(|t| t != ACCESS_TOKEN_TYPE) {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request", "only access tokens are issued");
    }
    let now = now();
    let Ok(claims) = jwt::verify(p, subject, jwt::Accept::Live("at+jwt")) else { return bad("subject_token is not a live token from this issuer") };
    let user_grant = match claims.get("jti").and_then(Value::as_str) {
        Some(j) => app.store.grant(j, now).await.ok().flatten(),
        None => None,
    };
    let Some(user_grant) = user_grant else {
        return bad("subject_token was revoked");
    };
    // The Agent's id, or a resource it serves whose clients ask for tokens
    // by its URL (delegation.subjectAudiences, held by this Agent alone).
    let subject_audiences = agent.delegation.as_ref().map_or(&[][..], |d| d.subject_audiences.as_slice());
    let accepted = |a: &str| a == agent.id || subject_audiences.iter().any(|s| s == a);
    let aud_is_agent = match claims.get("aud") {
        Some(Value::String(a)) => accepted(a),
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str().is_some_and(accepted)),
        _ => false,
    };
    if !aud_is_agent {
        let aud = match claims.get("aud") {
            Some(Value::String(a)) => a.clone(),
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
            _ => "(none)".to_string(),
        };
        return bad(&format!(
            "subject_token's aud is {aud}, not {id}{also}: the token passed to {id} must be requested with resource={id}, which the Agent or client requesting it must list in its audiences, or with a resource in the Agent's delegation.subjectAudiences",
            id = agent.id,
            also = if subject_audiences.is_empty() { String::new() } else { format!(" or one of {}", subject_audiences.join(", ")) }
        ));
    }
    let sub = claims.get("sub").and_then(Value::as_str).unwrap_or_default();
    if sub.starts_with("agent:") {
        return bad("subject_token is an Agent's own token, not a user's");
    }
    let delegation = match may_delegate(agent, &user_grant.claims) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let chain = act_chain(&claims);
    if let Some(gone) = chain.iter().find(|a| !p.cfg.agents.iter().any(|x| &x.id == *a)) {
        return bad(&format!("{gone} in the subject_token's act chain is not an enabled Agent"));
    }
    if let Some(revoked) = revoked_in_chain(&p.cfg.agents, &chain, claims.get("iat").and_then(Value::as_u64).unwrap_or(0)) {
        return bad(&format!("{revoked} in the subject_token's act chain had its certificate revoked after the token was issued"));
    }
    if chain.contains(&agent.id) {
        return bad(&format!("{} already acts in this chain", agent.id));
    }
    if chain.len() as u32 + 1 > delegation.max_depth {
        return bad(&format!("{} may act at most {} deep (delegation.maxDepth)", agent.id, delegation.max_depth));
    }
    let scope = match delegated_scope(form.get("scope").map(String::as_str), Some(claims.get("scope").and_then(Value::as_str).unwrap_or_default()), &delegation.max_scopes) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let audience = match agent_audience(agent, form) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let exp = claims.get("exp").and_then(Value::as_u64).unwrap_or(now);
    let ttl = agent.token_ttl_secs.min(exp.saturating_sub(now));
    if ttl == 0 {
        return bad("subject_token has expired");
    }
    let mut act = json!({ "sub": agent.id });
    if let Some(inner) = claims.get("act") {
        act["act"] = inner.clone();
    }
    let mut extra = Map::from_iter([("act".to_string(), act)]);
    extra.insert("agent_tools".into(), json!(intersect_tools(&subject_tools(&claims), &agent.tools)));
    // The client that handed the user over stays named down the chain.
    if let Some(by) = claims.get("handoff_by").filter(|v| v.is_string()) {
        extra.insert("handoff_by".into(), by.clone());
    }
    issue(app, p, Issue { grant: "token_exchange", sub, client_id: &agent.id, audience, scope, ttl, user: user_grant.claims, extra, typed: true, workload: Some(workload) }, now).await
}

/// RFC 8693 for a Confidential client with `exchange_agents`: a user token
/// issued to the client becomes one whose audience is an Agent, which that
/// Agent can then exchange to act for the user. The client hands the user
/// over; it is not an actor, so the chain reads user → Agent.
async fn handoff(app: &App, p: &ProviderRt, form: &HashMap<String, String>, c: &Client) -> Response {
    if c.secret_sha256.is_none() || c.exchange_agents.is_empty() {
        return token_error(StatusCode::BAD_REQUEST, "unauthorized_client", "this client may not exchange tokens (OIDCClient tokenExchange)");
    }
    let bad = |why: &str| {
        log::info!("{}: exchange by {} refused: {why}", p.cfg.key, c.client_id);
        token_error(StatusCode::BAD_REQUEST, "invalid_grant", why)
    };
    let (Some(subject), Some(ACCESS_TOKEN_TYPE)) = (form.get("subject_token"), form.get("subject_token_type").map(String::as_str)) else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request", "subject_token and subject_token_type (an access token) are required");
    };
    if form.contains_key("actor_token") || form.get("requested_token_type").is_some_and(|t| t != ACCESS_TOKEN_TYPE) {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request", "no actor_token; only access tokens are issued");
    }
    let now = now();
    let Ok(claims) = jwt::verify(p, subject, jwt::Accept::Live("at+jwt")) else { return bad("subject_token is not a live token from this issuer") };
    let user_grant = match claims.get("jti").and_then(Value::as_str) {
        Some(j) => app.store.grant(j, now).await.ok().flatten(),
        None => None,
    };
    let Some(user_grant) = user_grant else {
        return bad("subject_token was revoked");
    };
    if claims.get("client_id").and_then(Value::as_str) != Some(c.client_id.as_str()) {
        return bad("subject_token was not issued to this client");
    }
    let sub = claims.get("sub").and_then(Value::as_str).unwrap_or_default();
    let for_agent = match claims.get("aud") {
        Some(Value::String(a)) => a.starts_with("agent:"),
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str().is_some_and(|a| a.starts_with("agent:"))),
        _ => false,
    };
    if sub.starts_with("agent:") || claims.get("act").is_some() || for_agent {
        return bad("subject_token is not a user's own token");
    }
    let Some(target) = form.get("resource") else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_target", "resource must name the Agent (agent:<namespace>/<name>)");
    };
    let named = c.exchange_agents.iter().any(|a| a == target || a.strip_suffix('*').is_some_and(|pre| target.starts_with(pre)));
    let agent = match p.cfg.agents.iter().find(|a| &a.id == target) {
        Some(a) if named && a.delegation.is_some() => a,
        _ => {
            log::info!("{}: exchange by {} refused: {target} is not an enabled, delegating Agent in its tokenExchange.agents", p.cfg.key, c.client_id);
            return token_error(StatusCode::BAD_REQUEST, "invalid_target", &format!("resource {target} is not an Agent this client may hand users to: it must be an enabled Agent with delegation.enabled, named in this OIDCClient's tokenExchange.agents"));
        }
    };
    let scope = match delegated_scope(form.get("scope").map(String::as_str), Some(claims.get("scope").and_then(Value::as_str).unwrap_or_default()), &[]) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let exp = claims.get("exp").and_then(Value::as_u64).unwrap_or(now);
    // Only the Agent can redeem it, and it does so at once: it lives no
    // longer than the Agent's own tokens.
    let ttl = agent.token_ttl_secs.min(exp.saturating_sub(now));
    if ttl == 0 {
        return bad("subject_token has expired");
    }
    // Not an actor (act is for Agents and their depth), but named: tokens
    // down the chain say which client handed the user over.
    let extra = Map::from_iter([("handoff_by".to_string(), json!(c.client_id))]);
    issue(app, p, Issue { grant: "token_exchange", sub, client_id: &c.client_id, audience: target, scope, ttl, user: user_grant.claims, extra, typed: true, workload: None }, now).await
}

/// JWT bearer with an ID-JAG from the upstream: a token for the user it
/// names, to the client it names.
pub async fn id_jag(app: &App, p: &ProviderRt, form: &HashMap<String, String>, caller: &Caller) -> Response {
    let bad = |why: &str| {
        log::info!("{}: ID-JAG from {} refused: {why}", p.cfg.key, caller.id());
        token_error(StatusCode::BAD_REQUEST, "invalid_grant", why)
    };
    let Some(assertion) = form.get("assertion") else { return token_error(StatusCode::BAD_REQUEST, "invalid_request", "assertion is required") };
    let now = now();
    let jag = match app.upstreams.verify_id_jag(&p.cfg.upstream, assertion, &p.cfg.issuer, now).await {
        Ok(c) => c,
        Err(e) => return bad(&e),
    };
    let s = |k: &str| jag.get(k).and_then(Value::as_str).unwrap_or_default();
    if s("client_id") != caller.id() {
        return bad("the assertion is for another client");
    }
    if let Some(r) = jag.get("resource").and_then(Value::as_str)
        && form.get("resource").is_some_and(|f| f != r)
    {
        return bad("resource differs from the assertion's");
    }
    let mut form = form.clone();
    if let Some(r) = jag.get("resource").and_then(Value::as_str) {
        form.entry("resource".into()).or_insert_with(|| r.to_string());
    }
    let exp = jag.get("exp").and_then(Value::as_u64).unwrap_or(now);
    match app.store.use_assertion(&format!("{}|{}", s("iss"), s("jti")), exp + 60).await {
        Ok(true) => {}
        Ok(false) => return bad("the assertion was already used"),
        Err(e) => return server_error(p, &e),
    }
    let sub = s("sub").to_string();
    let user = with_sub(&Value::Object(user_claims(&jag, &p.cfg.groups_claim)), &sub);
    let granted = jag.get("scope").and_then(Value::as_str);
    match caller {
        Caller::Client(c) if c.secret_sha256.is_none() => token_error(StatusCode::BAD_REQUEST, "unauthorized_client", "an ID-JAG needs a Confidential client or an Agent: this OIDCClient's clientType is Public"),
        Caller::Client(c) => {
            if !in_allowed_groups(c, &user) {
                return bad("the user is not in the client's allowedGroups");
            }
            let scope = match delegated_scope(form.get("scope").map(String::as_str), granted, &[]) {
                Ok(s) => s,
                Err(r) => return r,
            };
            let audience = form.get("resource").map_or(c.client_id.as_str(), String::as_str);
            let ttl = p.cfg.access_ttl_secs;
            issue(app, p, Issue { grant: "id_jag", sub: &sub, client_id: &c.client_id, audience, scope, ttl, user, extra: Map::new(), typed: true, workload: None }, now).await
        }
        Caller::Agent { agent, workload } => {
            let delegation = match may_delegate(agent, &user) {
                Ok(d) => d,
                Err(r) => return r,
            };
            let scope = match delegated_scope(form.get("scope").map(String::as_str), granted, &delegation.max_scopes) {
                Ok(s) => s,
                Err(r) => return r,
            };
            let audience = match agent_audience(agent, &form) {
                Ok(a) => a,
                Err(r) => return r,
            };
            let extra = Map::from_iter([("act".to_string(), json!({ "sub": agent.id })), ("agent_tools".to_string(), json!(agent.tools))]);
            issue(app, p, Issue { grant: "id_jag", sub: &sub, client_id: &agent.id, audience, scope, ttl: agent.token_ttl_secs, user, extra, typed: true, workload: Some(workload) }, now).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_lists_intersect_to_the_narrower_pattern() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let none: &[&str] = &[];
        for (a, b, want) in [
            (none, &["echo"][..], none),
            (&["github.*"], none, none),
            (&["*"], &["echo"], &["echo"]),
            (&["github.*"], &["*"], &["github.*"]),
            (&["*"], &["*"], &["*"]),
            (&["github.*", "echo"], &["github.read*", "jira.*"], &["github.read*"]),
            (&["github.read_issue"], &["github.*"], &["github.read_issue"]),
            (&["a"], &["b"], none),
        ] {
            assert_eq!(intersect_tools(&v(a), &v(b)), v(want), "{a:?} and {b:?}");
        }
    }

    #[test]
    fn a_subject_token_without_agent_tools_allows_any_tool_only_when_it_is_a_user_s() {
        for (claims, want) in [
            (json!({"sub": "alice"}), vec!["*"]),
            (json!({"sub": "alice", "act": {"sub": "agent:apps/a"}}), vec![]),
            (json!({"sub": "agent:apps/a"}), vec![]),
            (json!({"sub": "alice", "agent_tools": ["echo"]}), vec!["echo"]),
            (json!({"sub": "alice", "act": {"sub": "agent:apps/a"}, "agent_tools": []}), vec![]),
        ] {
            assert_eq!(subject_tools(&claims), want, "{claims}");
        }
    }

    #[test]
    fn a_delegated_scope_only_narrows() {
        let max = vec!["read".to_string(), "write".to_string()];
        assert_eq!(delegated_scope(None, Some("openid read write admin"), &max).unwrap(), "read write");
        assert_eq!(delegated_scope(Some("read"), Some("read write"), &max).unwrap(), "read");
        assert!(delegated_scope(Some("admin"), Some("admin read"), &max).is_err(), "beyond maxScopes");
        assert!(delegated_scope(Some("write"), Some("read"), &[]).is_err(), "beyond the user's");
        assert!(delegated_scope(Some("offline_access"), Some("offline_access"), &[]).is_err());
        assert_eq!(delegated_scope(None, None, &[]).unwrap(), "");
    }

    #[test]
    fn the_act_chain_reads_outermost_first() {
        let c = json!({ "act": { "sub": "agent:a/two", "act": { "sub": "agent:a/one" } } });
        assert_eq!(act_chain(&c), vec!["agent:a/two".to_string(), "agent:a/one".to_string()]);
        assert!(act_chain(&json!({})).is_empty());
    }
}
