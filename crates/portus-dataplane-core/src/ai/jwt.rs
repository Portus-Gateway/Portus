//! OAuth bearer tokens (JWTs) as an alternative to Portus API keys, verified
//! on the data plane against the issuer's public keys. The controller fetches
//! each JWKS and ships it in the config, like every other JWT surface's;
//! nothing here calls out.
//! A verified token is cached by its hash for its remaining lifetime, so the
//! hot path is the same hash lookup a Portus key costs.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, TryLockError};

use dashmap::DashMap;
use sha2::{Digest, Sha256};

use super::keys::{KeyInfo, Vouched};
use crate::jwt::{verify_claims, Binding, Jwks};

/// What an AIRoute accepts: tokens from `issuer` for `audience`, verified
/// with the keys of `key_set`, with the tenant and the tool list read from
/// the named claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtPolicy {
    pub issuer: Arc<str>,
    /// The key set (`IssuerKeys.key_set`) tokens are verified with.
    pub key_set: Arc<str>,
    /// Required `aud`; empty refuses every token.
    pub audience: Arc<str>,
    /// Claim naming the tenant (`groups[0]`-style paths are not supported;
    /// a string claim, or the first string of an array claim).
    pub tenant_claim: Arc<str>,
    /// Claim listing the MCP tools the subject may call: an array of
    /// strings or a space-separated string (OAuth `scope` style). None: no
    /// claim grants tools.
    pub tools_claim: Option<Arc<str>>,
    /// `tools: Any`: every subject may call every tool.
    pub tools_any: bool,
    /// Scopes a client should request from the issuer, space-separated:
    /// advertised as `scopes_supported` in the protected-resource metadata
    /// and in the 401 challenge.
    pub scopes: Arc<str>,
    /// Claim listing the subject's groups (array of strings, or one string).
    pub groups_claim: Arc<str>,
    /// MCP tools granted per group. A subject may call the union of the
    /// tools mapped from its groups and the tools its tools claim lists.
    /// Unless `tools_any`, a subject that ends up with no tools is refused
    /// every `tools/call`.
    pub tools_by_group: Arc<[(String, Vec<String>)]>,
}

/// The `WWW-Authenticate` value a 401 carries on a route that accepts
/// OAuth tokens (RFC 9728 §5.1 / MCP authorization): where the metadata
/// document for this request path lives, the scopes to ask for, and
/// `invalid_token` when a token was presented and refused.
pub fn challenge_header(scheme: &str, host: &str, path: &str, policy: &JwtPolicy, token_presented: bool) -> String {
    let path = path.trim_end_matches('/');
    let mut v = format!(r#"Bearer realm="portus", resource_metadata="{scheme}://{host}/.well-known/oauth-protected-resource{path}""#);
    if !policy.scopes.is_empty() {
        v.push_str(&format!(r#", scope="{}""#, policy.scopes));
    }
    if token_presented {
        v.push_str(r#", error="invalid_token""#);
    }
    v
}

/// MCP step-up (authorization spec, "insufficient scope"): on a route that
/// reads the callable tools from the token's `scope`, a refused `tools/call`
/// answers 403 with the scopes to re-authorize with: the route's, those the
/// token already carries (`held`) and the tool's. None where more scope
/// would not help (tools come from another claim) or the tool name cannot be
/// quoted.
pub fn step_up_header(scheme: &str, host: &str, path: &str, policy: &JwtPolicy, held: &[String], tool: &str) -> Option<String> {
    let quotable = |s: &str| !s.is_empty() && !s.contains(|c: char| c == '"' || c == '\\' || c.is_whitespace() || c.is_control());
    if policy.tools_claim.as_deref() != Some("scope") || !quotable(tool) {
        return None;
    }
    let mut scopes: Vec<&str> = policy.scopes.split_whitespace().collect();
    for s in held.iter().map(String::as_str).chain([tool]) {
        if quotable(s) && !scopes.contains(&s) {
            scopes.push(s);
        }
    }
    let path = path.trim_end_matches('/');
    Some(format!(
        r#"Bearer realm="portus", error="insufficient_scope", scope="{}", resource_metadata="{scheme}://{host}/.well-known/oauth-protected-resource{path}""#,
        scopes.join(" ")
    ))
}

/// The protected-resource metadata document (RFC 9728) for `resource`.
pub fn metadata_document(resource: &str, issuer: &str, scopes: &str) -> String {
    let scopes: Vec<&str> = scopes.split_whitespace().collect();
    format!(
        r#"{{"resource":{},"authorization_servers":[{}],"bearer_methods_supported":["header"],"scopes_supported":{},"resource_name":"Portus"}}"#,
        serde_json::to_string(resource).unwrap_or_default(),
        serde_json::to_string(issuer).unwrap_or_default(),
        serde_json::to_string(&scopes).unwrap_or_default()
    )
}

/// Whether a presented credential looks like a JWT (three base64url parts).
pub fn looks_like_jwt(token: &str) -> bool {
    token.len() > 20 && token.bytes().filter(|b| *b == b'.').count() == 2 && !token.contains(' ')
}

/// The subject's key info when `token` is a valid token from the policy's
/// issuer; `None` refuses it. Requests go through [`TokenCache`], which also
/// checks the token's certificate binding.
#[cfg(test)]
fn verify(token: &str, policy: &JwtPolicy, jwks: &Jwks, now_unix_secs: u64) -> Option<(KeyInfo, u64)> {
    verify_chain(token, policy, jwks, now_unix_secs).map(|v| (v.info, v.exp))
}

/// [`verify`], with who the token speaks for (`sub` and `act` chain).
fn verify_chain(token: &str, policy: &JwtPolicy, jwks: &Jwks, now_unix_secs: u64) -> Option<Verified> {
    let audiences: &[&str] = if policy.audience.is_empty() { &[] } else { &[policy.audience.as_ref()] };
    let (claims, exp) = verify_claims(token, &policy.issuer, &policy.key_set, audiences, jwks, now_unix_secs)?;
    let sub = claims.get("sub")?.as_str()?;
    let tenant = match claims.get(policy.tenant_claim.as_ref()) {
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(serde_json::Value::Array(a)) => a.first().and_then(|v| v.as_str()).unwrap_or(""),
        _ => "",
    };
    let claimed: Vec<String> = match policy.tools_claim.as_deref().and_then(|c| claims.get(c)) {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str()).map(str::to_string).collect(),
        Some(serde_json::Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
        _ => Vec::new(),
    };
    let groups: Vec<String> = match claims.get(policy.groups_claim.as_ref()) {
        _ if policy.tools_by_group.is_empty() => Vec::new(),
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str()).map(str::to_string).collect(),
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };
    let mut tools = claimed.clone();
    for (group, granted) in policy.tools_by_group.iter() {
        if groups.contains(group) {
            for t in granted {
                if !tools.contains(t) {
                    tools.push(t.clone());
                }
            }
        }
    }
    if tools.is_empty() && policy.tools_any {
        tools.push("*".to_string());
    }
    // The name people read in the ledger: an address or username when the
    // token has one, else the opaque subject (dex's `sub` is a protobuf).
    let name = ["email", "preferred_username", "name"]
        .iter()
        .find_map(|c| claims.get(*c).and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
        .unwrap_or(sub);
    // A delegated token is the agent's (the outermost actor) acting for the
    // user: the agent is charged, the user is the row's subject.
    let chain = crate::jwt::acting_chain(&claims);
    let actor = claims.get("act").and_then(|a| a.get("sub")).and_then(|s| s.as_str()).filter(|s| !s.is_empty());
    let (key_sub, key_name, acting_for) = match actor {
        Some(agent) => (agent, agent, Some(Arc::from(name))),
        None => (sub, name, None),
    };
    let info = KeyInfo {
        id: subject_id(&policy.issuer, key_sub),
        tenant: Arc::from(tenant),
        name: Arc::from(key_name),
        // A token limits tools, never models.
        allowed_models: Arc::from(vec!["*".to_string()]),
        allowed_tools: Arc::from(tools),
        expires_unix_secs: exp,
        token_limit: 0,
        call_limit: 0,
        labels: Arc::from(Vec::new()),
        acting_for,
        // An Agent's token without the claim (or with a malformed one) may call no tool.
        tool_ceiling: match claims.get("agent_tools") {
            Some(serde_json::Value::Array(a)) => Some(a.iter().filter_map(|v| v.as_str()).map(str::to_string).collect()),
            Some(_) => Some(Arc::from(Vec::new())),
            None if actor.is_some() || sub.starts_with("agent:") => Some(Arc::from(Vec::new())),
            None => None,
        },
        grants_seen: Some(Arc::new(GrantsSeen { tools_claim: claimed, groups })),
        vouched: Some(Arc::new(Vouched { issuer: Arc::clone(&policy.issuer), actors: chain.get(1..).unwrap_or_default().into() })),
    };
    Some(Verified { info, exp, chain, iat: crate::jwt::issued_at(&claims), binding: Binding::of(&claims) })
}

/// What a token's tools claim and groups claim held, so a refusal can say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantsSeen {
    pub tools_claim: Vec<String>,
    /// Read only when the route maps groups to tools.
    pub groups: Vec<String>,
}

/// Why a verified token without `*` may not make a `tools/call` whose
/// `params.name` is missing or not a string.
pub const UNNAMED_TOOL_REFUSAL: &str = "tools/call is refused: params.name is not a string, and this token is granted named tools, not any tool";

/// Why a verified token may not call `tool`: what granted it which tools,
/// and the setting that grants more. Names claim values, never the token.
pub fn tool_refusal(policy: &JwtPolicy, info: &KeyInfo, tool: &str) -> String {
    if super::keys::name_allowed(&info.allowed_tools, tool) {
        let ceiling = info.tool_ceiling.as_deref().unwrap_or_default();
        if ceiling.is_empty() {
            return format!(r#"tool {tool} is refused: this agent's spec.tools is empty (set ["*"] for any tool)"#);
        }
        return format!("tool {tool} is outside this agent's tools: the token's agent_tools claim holds [{}], set by the Agent's spec.tools", ceiling.join(", "));
    }
    let seen = info.grants_seen.as_deref();
    let mut found = Vec::new();
    if let Some(claim) = &policy.tools_claim {
        found.push(format!("claim {claim:?} (auth.jwt.toolsClaim) holds [{}]", seen.map(|s| s.tools_claim.join(", ")).unwrap_or_default()));
    }
    if !policy.tools_by_group.is_empty() {
        let groups = seen.map(|s| s.groups.as_slice()).unwrap_or_default();
        let mapped: Vec<&str> = policy.tools_by_group.iter().filter(|(g, _)| groups.contains(g)).flat_map(|(_, t)| t.iter().map(String::as_str)).collect();
        found.push(format!("groups [{}] (claim {:?}) are granted [{}] by auth.jwt.toolsByGroup", groups.join(", "), policy.groups_claim, mapped.join(", ")));
    }
    if found.is_empty() {
        return format!("tool {tool} is refused: this route's auth.jwt names no tools source; set auth.jwt.toolsByGroup, auth.jwt.toolsClaim or auth.jwt.tools: Any");
    }
    format!("tool {tool} is not granted to this token: {}", found.join("; "))
}

/// A stable id for (issuer, subject) that fits the ledger's signed 64-bit
/// key id column.
pub fn subject_id(issuer: &str, sub: &str) -> u64 {
    let mut h = Sha256::new();
    h.update(issuer.as_bytes());
    h.update([0]);
    h.update(sub.as_bytes());
    let d = h.finalize();
    u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]) >> 1
}

/// A verified token: its subject, expiry, who it speaks for (so a subject
/// denied since is refused on a cache hit too) and what it must be presented
/// with.
struct Verified {
    info: KeyInfo,
    exp: u64,
    chain: Vec<Arc<str>>,
    iat: u64,
    binding: Binding,
}

/// What a cache entry is keyed by: the token and every input that decided
/// whether and how it verified (the route's policy and the issuer's keys), so
/// a token verified for one route or config is never reused by another.
fn cache_key(token: &str, policy: &JwtPolicy, keys: Option<[u8; 32]>) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut field = |b: &[u8]| {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    };
    field(token.as_bytes());
    field(policy.issuer.as_bytes());
    field(policy.key_set.as_bytes());
    field(policy.audience.as_bytes());
    field(policy.tenant_claim.as_bytes());
    field(policy.tools_claim.as_deref().map_or(&[0xff][..], str::as_bytes));
    field(&[u8::from(policy.tools_any)]);
    field(policy.groups_claim.as_bytes());
    for (group, tools) in policy.tools_by_group.iter() {
        field(group.as_bytes());
        tools.iter().for_each(|t| field(t.as_bytes()));
        field(&[0xff]);
    }
    field(keys.as_ref().map_or(&[][..], |k| &k[..]));
    h.finalize().into()
}

/// Verified tokens by token, route policy and issuer keys, until they expire.
pub struct TokenCache {
    entries: DashMap<[u8; 32], Verified>,
    /// Entries held, kept beside the map: `DashMap::len` locks every shard.
    count: AtomicUsize,
    cap: usize,
    /// Held by the one caller making room; the value is the first key byte
    /// its eviction starts from, so successive evictions move through the keys.
    room: Mutex<u8>,
}

impl TokenCache {
    pub fn new(cap: usize) -> Self {
        Self { entries: DashMap::new(), count: AtomicUsize::new(0), cap, room: Mutex::new(0) }
    }

    /// The subject for `token` presented on a connection that showed
    /// `client_cert` (its thumbprint): from the cache, or verified now and
    /// remembered. Denied subjects and the certificate binding are checked on
    /// every call.
    pub fn get_or_verify(&self, token: &str, client_cert: Option<&str>, policy: &JwtPolicy, jwks: &Jwks, now_unix_secs: u64) -> Option<KeyInfo> {
        let hash = cache_key(token, policy, jwks.fingerprint(&policy.key_set));
        if let Some(hit) = self.entries.get(&hash) {
            if hit.exp > now_unix_secs {
                let usable = !jwks.denies(&policy.key_set, &hit.chain, hit.iat) && hit.binding.holds(client_cert);
                return usable.then(|| hit.info.clone());
            }
            drop(hit);
            if self.entries.remove(&hash).is_some() {
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let verified = verify_chain(token, policy, jwks, now_unix_secs)?;
        let info = verified.binding.holds(client_cert).then(|| verified.info.clone());
        if self.len() >= self.cap && !self.make_room(now_unix_secs) {
            return info; // another caller is making room: answer, uncached
        }
        if self.entries.insert(hash, verified).is_none() {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
        info
    }

    /// Evicts down to seven eighths of the cap or a little below, so the next
    /// eighth of misses insert without a pass over every shard: expired
    /// entries, and every live one whose key starts in a window of the key
    /// space sized to what must go, starting where the last window ended. One caller at a time:
    /// false, having done nothing, while another is at it.
    fn make_room(&self, now_unix_secs: u64) -> bool {
        let mut from = match self.room.try_lock() {
            Ok(from) => from,
            Err(TryLockError::WouldBlock) => return false,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        let low = self.cap - self.cap.div_ceil(8);
        // Windows advance through the 256 first-byte values, so this many
        // passes have covered every key.
        for _ in 0..256 {
            let count = self.len();
            if count <= low {
                break;
            }
            // Every key in the window goes, whatever order the map visits
            // them in, so each entry is evicted once the windows reach it.
            let width = (256 * (count - low) / count).clamp(1, 256);
            let start = *from;
            let mut dropped = 0;
            self.entries.retain(|key, v| {
                let keep = v.exp > now_unix_secs && usize::from(key[0].wrapping_sub(start)) >= width;
                dropped += usize::from(!keep);
                keep
            });
            self.count.fetch_sub(dropped, Ordering::Relaxed);
            *from = start.wrapping_add(width as u8);
        }
        true
    }

    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::tests::{issuer_keys, now, token};

    fn policy() -> JwtPolicy {
        JwtPolicy {
            issuer: Arc::from("https://dex.example.com"),
            key_set: Arc::from("https://dex.example.com"),
            audience: Arc::from("portus"),
            tenant_claim: Arc::from("groups"),
            tools_claim: Some(Arc::from("scope")),
            tools_any: false,
            scopes: Arc::from("openid profile email groups"),
            groups_claim: Arc::from("groups"),
            tools_by_group: Arc::from(Vec::new()),
        }
    }

    #[test]
    fn groups_grant_tools_and_an_unmapped_subject_gets_none() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let p = JwtPolicy {
            tools_by_group: Arc::from(vec![("eng".to_string(), vec!["github.*".to_string(), "echo".to_string()]), ("ops".to_string(), vec!["fleet_report".to_string(), "echo".to_string()])]),
            ..policy()
        };
        let mint = |groups: serde_json::Value, scope: Option<&str>| {
            let mut c = serde_json::json!({"aud":"portus","iss":"https://dex.example.com","sub":"u","exp":now()+600,"groups":groups});
            if let Some(s) = scope {
                c["scope"] = serde_json::Value::String(s.to_string());
            }
            token(&key, "k1", c)
        };
        let tools = |t: &str| verify(t, &p, &set, now()).expect("valid").0.allowed_tools.to_vec();
        assert_eq!(tools(&mint(serde_json::json!(["eng"]), None)), vec!["github.*", "echo"]);
        assert_eq!(tools(&mint(serde_json::json!(["eng", "ops"]), None)), vec!["github.*", "echo", "fleet_report"], "union, no duplicates");
        assert_eq!(tools(&mint(serde_json::json!("ops"), None)), vec!["fleet_report", "echo"], "a string groups claim");
        assert_eq!(tools(&mint(serde_json::json!(["eng"]), Some("deploy"))), vec!["deploy", "github.*", "echo"], "the tools claim still counts");
        assert_eq!(tools(&mint(serde_json::json!(["sales"]), None)), Vec::<String>::new(), "unmapped: nothing, not everything");
        assert!(tools(&mint(serde_json::json!([]), None)).is_empty());
        let info = verify(&mint(serde_json::json!(["sales"]), None), &p, &set, now()).unwrap().0;
        assert_eq!(super::super::keys::check_access(&info, super::super::keys::Access::ToolCall(Some("echo"))), Err(super::super::keys::Refusal::ToolNotAllowed));
        assert_eq!(super::super::keys::check_access(&info, super::super::keys::Access::Other), Ok(()), "tools/list and initialize still work");
        // Without a map the claim alone decides, and a token without the claim gets nothing.
        assert!(verify(&mint(serde_json::json!(["sales"]), None), &policy(), &set, now()).unwrap().0.allowed_tools.is_empty());
    }

    #[test]
    fn a_route_grants_tools_only_from_the_source_it_names() {
        use super::super::keys::{check_access, Access, Refusal};
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let t = token(&key, "k1", serde_json::json!({"aud":"portus","iss":"https://dex.example.com","sub":"u","exp":now()+600,"scope":"openid email deploy","groups":["eng"]}));
        let call = |p: &JwtPolicy, tool: &str| check_access(&verify(&t, p, &set, now()).unwrap().0, Access::ToolCall(Some(tool)));
        let none = JwtPolicy { tools_claim: None, ..policy() };
        assert_eq!(call(&none, "deploy"), Err(Refusal::ToolNotAllowed), "no source: scope is not read");
        assert_eq!(check_access(&verify(&t, &none, &set, now()).unwrap().0, Access::Other), Ok(()), "tools/list and initialize still work");
        assert_eq!(call(&policy(), "deploy"), Ok(()), "toolsClaim: scope");
        assert_eq!(call(&JwtPolicy { tools_any: true, ..none.clone() }, "anything"), Ok(()), "tools: Any");
    }

    #[test]
    fn a_delegated_call_needs_both_the_user_s_group_grant_and_the_agent_s_tools() {
        use super::super::keys::{check_access, Access, Refusal};
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://dex.example.com";
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let p = JwtPolicy { tools_claim: None, tools_by_group: Arc::from(vec![("readers".to_string(), vec!["github.read*".to_string()])]), ..policy() };
        let t = token(&key, "k1", serde_json::json!({"aud":"portus","iss":iss,"sub":"u-1","exp":now()+60,"groups":["readers"],"agent_tools":["github.*"],"act":{"sub":"agent:apps/helper"}}));
        let info = verify(&t, &p, &set, now()).unwrap().0;
        assert_eq!(check_access(&info, Access::ToolCall(Some("github.read_issue"))), Ok(()));
        assert_eq!(check_access(&info, Access::ToolCall(Some("github.write"))), Err(Refusal::ToolNotAllowed), "the Agent may, the user was never granted it");
        let unmapped = token(&key, "k1", serde_json::json!({"aud":"portus","iss":iss,"sub":"u-2","exp":now()+60,"groups":["sales"],"agent_tools":["github.*"],"act":{"sub":"agent:apps/helper"}}));
        assert_eq!(check_access(&verify(&unmapped, &p, &set, now()).unwrap().0, Access::ToolCall(Some("github.read_issue"))), Err(Refusal::ToolNotAllowed), "agent_tools grants nothing");
    }

    #[test]
    fn a_refused_tool_names_what_granted_the_token_its_tools_and_the_setting() {
        use super::super::keys::Refusal;
        use super::super::usage::Dialect;
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://dex.example.com";
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let t = token(&key, "k1", serde_json::json!({"aud":"portus","iss":iss,"sub":"u","exp":now()+60,"scope":"openid email","groups":["sales"]}));
        let body = |p: &JwtPolicy, tool: &str| {
            let info = verify(&t, p, &set, now()).unwrap().0;
            let reply = Refusal::ToolNotAllowed.reply_with(Dialect::Mcp, &tool_refusal(p, &info, tool), Some("7"));
            let v: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            v["error"]["message"].as_str().unwrap().to_string()
        };
        assert_eq!(body(&policy(), "deploy"), r#"tool deploy is not granted to this token: claim "scope" (auth.jwt.toolsClaim) holds [openid, email]"#);
        let groups = JwtPolicy { tools_by_group: Arc::from(vec![("eng".to_string(), vec!["deploy".to_string()])]), ..policy() };
        assert!(body(&groups, "deploy").ends_with(r#"; groups [sales] (claim "groups") are granted [] by auth.jwt.toolsByGroup"#), "{}", body(&groups, "deploy"));
        assert!(body(&JwtPolicy { tools_claim: None, ..policy() }, "deploy").contains("names no tools source; set auth.jwt.toolsByGroup, auth.jwt.toolsClaim or auth.jwt.tools: Any"));
        let delegated = token(&key, "k1", serde_json::json!({"aud":"portus","iss":iss,"sub":"u","exp":now()+60,"scope":"github.*","agent_tools":["github.read*"],"act":{"sub":"agent:apps/helper"}}));
        let info = verify(&delegated, &policy(), &set, now()).unwrap().0;
        assert_eq!(tool_refusal(&policy(), &info, "github.write"), "tool github.write is outside this agent's tools: the token's agent_tools claim holds [github.read*], set by the Agent's spec.tools");
        assert!(!body(&policy(), "deploy").contains(&t), "never the token");
    }

    #[test]
    fn a_refused_tool_asks_for_the_union_of_scopes_only_where_scope_grants_tools() {
        let mut p = policy();
        p.tools_claim = Some(Arc::from("scope"));
        p.scopes = Arc::from("openid mcp");
        let held = vec!["mcp".to_string(), "search".to_string()];
        assert_eq!(
            step_up_header("https", "mcp.example.com", "/mcp/", &p, &held, "deploy").as_deref(),
            Some(r#"Bearer realm="portus", error="insufficient_scope", scope="openid mcp search deploy", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp""#)
        );
        assert_eq!(step_up_header("https", "h", "/", &p, &[], "bad\"name"), None, "a tool name that cannot be quoted");
        p.tools_claim = Some(Arc::from("tools"));
        assert_eq!(step_up_header("https", "h", "/", &p, &[], "deploy"), None, "more scope would not help");
    }

    #[test]
    fn the_challenge_points_at_the_metadata_for_the_request_path_and_names_the_scopes() {
        let p = policy();
        assert_eq!(
            challenge_header("https", "mcp.example.com", "/mcp", &p, false),
            r#"Bearer realm="portus", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="openid profile email groups""#
        );
        assert!(challenge_header("http", "h", "/mcp/", &p, true).ends_with(r#", error="invalid_token""#));
        assert!(challenge_header("http", "h", "/", &p, false).contains("oauth-protected-resource\""));
        assert_eq!(
            metadata_document("https://mcp.example.com/mcp", "https://dex.example.com", "openid email federated:id"),
            r#"{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://dex.example.com"],"bearer_methods_supported":["header"],"scopes_supported":["openid","email","federated:id"],"resource_name":"Portus"}"#
        );
    }

    #[test]
    fn a_valid_token_yields_the_subject_with_tenant_and_tools_from_its_claims() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let expires = now() + 600;
        let t = token(&key, "k1", serde_json::json!({"iss":"https://dex.example.com","sub":"alice@example.com","aud":"portus","exp":expires,"groups":["team-a","eng"],"scope":"echo github.*"}));
        assert!(looks_like_jwt(&t));
        let (info, exp) = verify(&t, &policy(), &set, now()).expect("valid");
        assert_eq!(exp, expires);
        assert_eq!((info.tenant.as_ref(), info.name.as_ref()), ("team-a", "alice@example.com"), "sub is the name when no address claim exists");
        let t2 = token(&key, "k1", serde_json::json!({"iss":"https://dex.example.com","sub":"CiQw-opaque","aud":"portus","exp":now()+600,"email":"alice@example.com"}));
        let (info2, _) = verify(&t2, &policy(), &set, now()).expect("valid");
        assert_eq!(info2.name.as_ref(), "alice@example.com", "the email names the subject");
        assert_eq!(info2.id, subject_id("https://dex.example.com", "CiQw-opaque"), "the id still follows sub");
        assert_eq!(info.allowed_tools.as_ref(), &["echo".to_string(), "github.*".to_string()]);
        assert_eq!(super::super::keys::check_access(&info, super::super::keys::Access::Model(Some("any-model"))), Ok(()), "a token is never limited by model");
        assert_eq!(info.id, subject_id("https://dex.example.com", "alice@example.com"));
        assert!(info.id < 1 << 63);
        assert!(verify(&t, &JwtPolicy { audience: Arc::from(""), ..policy() }, &set, now()).is_none(), "a policy naming no audience accepts nothing");
    }

    #[test]
    fn a_delegated_token_charges_the_agent_for_the_user_and_a_denied_agent_is_refused_even_from_the_cache() {
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://dex.example.com";
        let t = token(&key, "k1", serde_json::json!({"iss":iss,"sub":"u-1","email":"alice@example.com","aud":"portus","exp":now()+60,"act":{"sub":"agent:apps/helper"}}));
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let (info, _) = verify(&t, &policy(), &set, now()).unwrap();
        assert_eq!((info.name.as_ref(), info.acting_for.as_deref()), ("agent:apps/helper", Some("alice@example.com")));
        assert_eq!(info.id, subject_id(iss, "agent:apps/helper"), "budgets per agent");
        let cache = TokenCache::new(16);
        assert!(cache.get_or_verify(&t, None, &policy(), &set, now()).is_some());
        let denied = vec!["agent:apps/helper".to_string()];
        let disabled = Jwks::from_issuers([(iss, jwks.as_str(), denied.as_slice())]);
        assert!(cache.get_or_verify(&t, None, &policy(), &disabled, now()).is_none(), "disabled after it was cached");
    }

    #[test]
    fn a_token_names_every_agent_that_acted_outermost_first_and_its_issuer() {
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://dex.example.com";
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let who = |claims: serde_json::Value| {
            let (info, _) = verify(&token(&key, "k1", claims), &policy(), &set, now()).unwrap();
            let v = info.vouched.unwrap();
            (v.actors.iter().map(|a| a.to_string()).collect::<Vec<_>>(), Some(v.issuer.to_string()))
        };
        let chained = serde_json::json!({"iss":iss,"sub":"u-1","aud":"portus","exp":now()+60,"act":{"sub":"agent:a/two","act":{"sub":"agent:a/one"}}});
        assert_eq!(who(chained), (vec!["agent:a/two".to_string(), "agent:a/one".to_string()], Some(iss.to_string())));
        let user = serde_json::json!({"iss":iss,"sub":"u-1","aud":"portus","exp":now()+60});
        assert_eq!(who(user), (Vec::new(), Some(iss.to_string())), "a user's own token names no agent");
    }

    #[test]
    fn a_certificate_bound_token_is_usable_only_with_its_certificate() {
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://dex.example.com";
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let mine = crate::jwt::cert_thumbprint(b"helper pod certificate");
        let theirs = crate::jwt::cert_thumbprint(b"stolen elsewhere");
        let t = token(&key, "k1", serde_json::json!({"iss":iss,"sub":"agent:apps/helper","aud":"portus","exp":now()+60,"cnf":{"x5t#S256":mine}}));
        let cache = TokenCache::new(16);
        assert!(cache.get_or_verify(&t, Some(&theirs), &policy(), &set, now()).is_none(), "another certificate");
        assert!(cache.get_or_verify(&t, None, &policy(), &set, now()).is_none(), "no certificate, from the cache");
        assert_eq!(cache.get_or_verify(&t, Some(&mine), &policy(), &set, now()).unwrap().name.as_ref(), "agent:apps/helper");
        assert!(cache.get_or_verify(&t, Some(&theirs), &policy(), &set, now()).is_none(), "a hit checks it again");
    }

    #[test]
    fn an_agent_s_tools_cap_what_its_scopes_grant() {
        use super::super::keys::{check_access, Access, Refusal};
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://dex.example.com";
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let t = token(&key, "k1", serde_json::json!({"iss":iss,"sub":"u-1","aud":"portus","exp":now()+60,"scope":"github.* echo","agent_tools":["github.read*"],"act":{"sub":"agent:apps/helper"}}));
        let (info, _) = verify(&t, &policy(), &set, now()).unwrap();
        assert_eq!(check_access(&info, Access::ToolCall(Some("github.read_issue"))), Ok(()));
        assert_eq!(check_access(&info, Access::ToolCall(Some("github.write_issue"))), Err(Refusal::ToolNotAllowed), "the scope grants it, the agent may not");
        assert_eq!(check_access(&info, Access::ToolCall(Some("echo"))), Err(Refusal::ToolNotAllowed));
        let unscoped = token(&key, "k1", serde_json::json!({"iss":iss,"sub":"agent:apps/helper","aud":"portus","exp":now()+60,"agent_tools":["echo"]}));
        let (info, _) = verify(&unscoped, &policy(), &set, now()).unwrap();
        assert_eq!(check_access(&info, Access::ToolCall(Some("echo"))), Err(Refusal::ToolNotAllowed), "no scope grants nothing; agent_tools only narrows");
        let any = JwtPolicy { tools_claim: None, tools_any: true, ..policy() };
        let (info, _) = verify(&unscoped, &any, &set, now()).unwrap();
        assert_eq!(check_access(&info, Access::ToolCall(Some("echo"))), Ok(()));
        assert_eq!(check_access(&info, Access::ToolCall(Some("other"))), Err(Refusal::ToolNotAllowed), "the ceiling applies under tools: Any");
    }

    #[test]
    fn an_agent_token_s_tools_come_only_from_its_agent_tools_claim() {
        use super::super::keys::{check_access, Access, Refusal};
        let (key, jwks) = issuer_keys("k1");
        let iss = "https://dex.example.com";
        let set = Jwks::from_entries([(iss, jwks.as_str())]);
        let any = JwtPolicy { tools_claim: None, tools_any: true, ..policy() };
        let user = serde_json::json!({"iss":iss,"aud":"portus","sub":"u-1","exp":now()+60});
        let delegated = serde_json::json!({"iss":iss,"aud":"portus","sub":"u-1","exp":now()+60,"act":{"sub":"agent:apps/helper"}});
        let own = serde_json::json!({"iss":iss,"aud":"portus","sub":"agent:apps/helper","exp":now()+60});
        let ok = Ok(());
        let no = Err(Refusal::ToolNotAllowed);
        // (claims, agent_tools claim, tool, verdict)
        let cases = [
            (&user, None, "echo", ok),
            (&delegated, None, "echo", no),
            (&own, None, "echo", no),
            (&own, Some(serde_json::json!([])), "echo", no),
            (&user, Some(serde_json::json!([])), "echo", no),
            (&own, Some(serde_json::json!("echo")), "echo", no),
            (&own, Some(serde_json::json!(["*"])), "echo", ok),
            (&delegated, Some(serde_json::json!(["*"])), "echo", ok),
        ];
        for (claims, agent_tools, tool, want) in cases {
            let mut c = claims.clone();
            if let Some(t) = &agent_tools {
                c["agent_tools"] = t.clone();
            }
            let info = verify(&token(&key, "k1", c.clone()), &any, &set, now()).unwrap().0;
            assert_eq!(check_access(&info, Access::ToolCall(Some(tool))), want, "{c} calling {tool}");
        }
        let info = verify(&token(&key, "k1", own.clone()), &any, &set, now()).unwrap().0;
        assert_eq!(tool_refusal(&any, &info, "echo"), r#"tool echo is refused: this agent's spec.tools is empty (set ["*"] for any tool)"#);
    }

    #[test]
    fn wrong_audience_issuer_key_or_expiry_refuses() {
        let (key, jwks) = issuer_keys("k1");
        let (other_key, _) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let claims = |aud: &str, iss: &str, exp: u64| serde_json::json!({"iss":iss,"sub":"bob","aud":aud,"exp":exp});
        assert!(verify(&token(&key, "k1", claims("other", "https://dex.example.com", now() + 60)), &policy(), &set, now()).is_none(), "audience");
        assert!(verify(&token(&key, "k1", claims("portus", "https://evil.example.com", now() + 60)), &policy(), &set, now()).is_none(), "issuer");
        assert!(verify(&token(&key, "k1", claims("portus", "https://dex.example.com", now() - 1)), &policy(), &set, now() + 120).is_none(), "expired");
        assert!(verify(&token(&other_key, "k1", claims("portus", "https://dex.example.com", now() + 60)), &policy(), &set, now()).is_none(), "signed by a key the issuer never published");
        let mut unknown_issuer = policy();
        unknown_issuer.issuer = Arc::from("https://nobody.example.com");
        unknown_issuer.key_set = Arc::from("https://nobody.example.com");
        assert!(verify(&token(&key, "k1", claims("portus", "https://dex.example.com", now() + 60)), &unknown_issuer, &set, now()).is_none(), "no keys for that issuer");
        assert!(verify("not.a.jwt", &policy(), &set, now()).is_none());
        assert!(!looks_like_jwt("portus_sk_0123456789abcdef0123456789abcdef01234567"));
    }

    #[test]
    fn the_cache_answers_repeat_tokens_until_they_expire() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let cache = TokenCache::new(2);
        let t = token(&key, "k1", serde_json::json!({"iss":"https://dex.example.com","sub":"carol","aud":"portus","exp":now()+3}));
        assert_eq!(cache.get_or_verify(&t, None, &policy(), &set, now()).unwrap().name.as_ref(), "carol");
        assert_eq!(cache.len(), 1);
        assert!(cache.get_or_verify(&t, None, &policy(), &set, now()).is_some());
        assert_eq!(cache.len(), 1, "the repeat is a hit");
        // The entry is for those keys: with the issuer's keys gone it is not used.
        assert!(cache.get_or_verify(&t, None, &policy(), &Jwks::default(), now()).is_none());
        assert!(cache.get_or_verify(&t, None, &JwtPolicy { audience: Arc::from("other"), ..policy() }, &set, now()).is_none(), "nor by a policy with another audience");
        // Past exp the entry is dropped and re-verification fails on exp.
        assert!(cache.get_or_verify(&t, None, &policy(), &set, now() + 4).is_none());
        assert!(cache.is_empty());
        // The cap bounds memory.
        for i in 0..5 {
            let t = token(&key, "k1", serde_json::json!({"aud":"portus","iss":"https://dex.example.com","sub":format!("u{i}"),"exp":now()+3}));
            cache.get_or_verify(&t, None, &policy(), &set, now());
        }
        assert!(cache.len() <= 2);
    }

    /// A full cache evicts down to a low-water mark, so a steady trickle of
    /// expiries does not send every miss through a pass over all shards;
    /// and while one caller makes room, the others neither evict nor overfill.
    #[test]
    fn a_full_cache_evicts_to_a_low_water_mark_one_caller_at_a_time() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let start = now();
        let mint = |i: usize, exp: u64| token(&key, "k1", serde_json::json!({"aud":"portus","iss":"https://dex.example.com","sub":format!("u{i}"),"exp":exp}));
        let cache = TokenCache::new(64);
        let originals: Vec<String> = (0..64).map(|i| mint(i, start + 100 + i as u64)).collect();
        for t in &originals {
            assert!(cache.get_or_verify(t, None, &policy(), &set, start).is_some());
        }
        // Two entries have expired: the miss evicts down to 56, not just those two.
        assert!(cache.get_or_verify(&mint(1000, start + 600), None, &policy(), &set, start + 102).is_some());
        assert!(cache.len() <= 57, "evicted to the low-water mark: {}", cache.len());

        // Full again, and another caller is making room: this one skips it.
        let mut i = 2000;
        while cache.len() < 64 {
            cache.get_or_verify(&mint(i, start + 600), None, &policy(), &set, start + 102);
            i += 1;
        }
        {
            let _busy = cache.room.lock().unwrap();
            assert!(cache.get_or_verify(&mint(i, start + 600), None, &policy(), &set, start + 102).is_some(), "still answered");
            assert_eq!(cache.len(), 64, "neither evicted nor overfilled");
        }
        assert_eq!(cache.len(), cache.entries.len(), "the count matches the map");
    }

    /// Successive evictions take successive windows of the key space, so
    /// every entry is evicted within one lap, and each eviction keeps most of
    /// the cache. Keys are fixed, so the outcome does not depend on the
    /// order the map visits them in.
    #[test]
    fn evictions_rotate_through_the_keys_and_keep_most_entries() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let start = now();
        let t = token(&key, "k1", serde_json::json!({"aud":"portus","iss":"https://dex.example.com","sub":"u","exp":start + 600}));
        let cache = TokenCache::new(256);
        let put = |k: [u8; 32]| {
            if cache.len() >= cache.cap {
                assert!(cache.make_room(start));
                assert!((128..=224).contains(&cache.len()), "most entries kept: {}", cache.len());
            }
            if cache.entries.insert(k, verify_chain(&t, &policy(), &set, start).unwrap()).is_none() {
                cache.count.fetch_add(1, Ordering::Relaxed);
            }
        };
        let originals: Vec<[u8; 32]> = (0..=255u8).map(|i| { let mut k = [0; 32]; k[0] = i; k }).collect();
        originals.iter().copied().for_each(&put);
        // Two caps' worth of new keys: more than the eight evictions of 32
        // a lap of the key space takes.
        for j in 0..512usize {
            let mut k = [0; 32];
            (k[0], k[1]) = ((j * 7 % 256) as u8, 1 + (j / 256) as u8);
            put(k);
        }
        let left = originals.iter().filter(|k| cache.entries.contains_key(*k)).count();
        assert_eq!(left, 0, "originals survived a lap of evictions");
        assert_eq!(cache.len(), cache.entries.len(), "the count matches the map");
    }

    #[test]
    fn a_full_cache_keeps_most_entries_and_counts_without_locking_every_shard() {
        let (key, jwks) = issuer_keys("k1");
        let set = Jwks::from_entries([("https://dex.example.com", jwks.as_str())]);
        let cache = TokenCache::new(16);
        let mint = |i: usize| token(&key, "k1", serde_json::json!({"aud":"portus","iss":"https://dex.example.com","sub":format!("u{i}"),"exp":now()+600}));
        let tokens: Vec<String> = (0..17).map(mint).collect();
        for t in &tokens {
            assert!(cache.get_or_verify(t, None, &policy(), &set, now()).is_some());
        }
        assert!((1..=15).contains(&cache.len()), "room was made, not by emptying: {}", cache.len());
        assert_eq!(cache.len(), cache.entries.len(), "the count matches the map");

        // A writer holding one shard does not block a size read.
        let held = *cache.entries.iter().next().unwrap().key();
        let _shard = cache.entries.get_mut(&held).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| tx.send(cache.len()).unwrap());
            let read = rx.recv_timeout(std::time::Duration::from_secs(2));
            drop(_shard);
            assert!(read.is_ok(), "len() waited on a held shard");
        });
    }
}
