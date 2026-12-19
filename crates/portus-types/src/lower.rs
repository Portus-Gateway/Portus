//! Lowering of one HTTP route rule into `RouteConfig`s, shared by the
//! controller (Gateway API objects) and the data plane's standalone mode
//! (YAML), so the two front ends cannot drift apart on how a rule is served.
//! Policies (auth, rate limits, IP lists, ...) are attached by each front end
//! afterwards.

use crate::{
    CorsConfig, HeaderMatch, HeaderMutation, MirrorBackend, PathRule, QueryParamMatch, RedirectFilter, RouteConfig,
    UrlRewriteFilter, WeightedBackend,
};

/// One rule: requests matching any of `matches` go to `backends`, with the
/// filters, timeouts and retries applied.
#[derive(Debug, Clone, Default)]
pub struct Rule {
    /// OR'd: each match becomes its own `RouteConfig`. Empty matches every
    /// request.
    pub matches: Vec<Match>,
    /// Several backends, or one with a weight other than 1 or its own request
    /// headers, are split by weight; one plain backend is routed to directly;
    /// none leaves the route to its filters (a redirect).
    pub backends: Vec<WeightedBackend>,
    pub request_headers: Option<HeaderMutation>,
    pub response_headers: Option<HeaderMutation>,
    pub redirect: Option<RedirectFilter>,
    pub url_rewrite: Option<UrlRewriteFilter>,
    pub mirrors: Vec<MirrorBackend>,
    pub cors: Option<CorsConfig>,
    /// 0: none.
    pub request_timeout_ms: u64,
    /// 0: none.
    pub backend_request_timeout_ms: u64,
    pub max_retries: u32,
    pub retry_codes: Vec<u32>,
}

/// The conditions of one match, all of which must hold.
#[derive(Debug, Clone, Default)]
pub struct Match {
    pub paths: Vec<PathRule>,
    pub headers: Vec<HeaderMatch>,
    /// Empty: any method.
    pub method: String,
    pub query_params: Vec<QueryParamMatch>,
}

/// The listener a rule is lowered for.
#[derive(Debug, Clone, Copy)]
pub struct Listener<'a> {
    pub name: &'a str,
    pub port: u32,
    pub hostname: &'a str,
}

/// Lower `rule` for `host` on `listener`: one `RouteConfig` per match (one for
/// a rule with no matches), protocol HTTP.
#[allow(deprecated)] // mirror_backend (field 21) is still populated for older dataplanes
pub fn lower_rule(rule: &Rule, host: &str, listener: Listener<'_>) -> Vec<RouteConfig> {
    let weighted = rule.backends.len() > 1 || rule.backends.iter().any(|b| b.weight != 1 || b.request_headers.is_some());
    let (service_name, port, weighted_backends) = match rule.backends.first() {
        None => (String::new(), 0, Vec::new()),
        Some(primary) if weighted => (primary.service_name.clone(), primary.port, rule.backends.clone()),
        Some(only) => (only.service_name.clone(), only.port, Vec::new()),
    };
    let no_criteria = [Match::default()];
    let matches = if rule.matches.is_empty() { &no_criteria[..] } else { &rule.matches[..] };
    matches
        .iter()
        .map(|m| RouteConfig {
            host: host.to_string(),
            paths: m.paths.clone(),
            service_name: service_name.clone(),
            port,
            protocol: "HTTP".to_string(),
            header_matches: m.headers.clone(),
            method_match: m.method.clone(),
            query_param_matches: m.query_params.clone(),
            request_headers: rule.request_headers.clone(),
            response_headers: rule.response_headers.clone(),
            redirect: rule.redirect.clone(),
            url_rewrite: rule.url_rewrite.clone(),
            listener_name: listener.name.to_string(),
            listener_port: listener.port,
            listener_hostname: listener.hostname.to_string(),
            mirror_backend: rule.mirrors.first().cloned(),
            mirror_backends: rule.mirrors.clone(),
            weighted_backends: weighted_backends.clone(),
            request_timeout_ms: rule.request_timeout_ms,
            backend_request_timeout_ms: rule.backend_request_timeout_ms,
            max_retries: rule.max_retries,
            retry_codes: rule.retry_codes.clone(),
            cors: rule.cors.clone(),
            ..Default::default()
        })
        .collect()
}
