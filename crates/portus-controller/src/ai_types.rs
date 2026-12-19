//! AI gateway CRDs under `portus-gateway.dev`: `AIProvider` (an LLM API the
//! gateway forwards to) and `AIRoute` (an HTTPRoute-shaped route that can
//! match on request body fields such as `model`).

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::gateway_types::{HTTPHeaderMatchCRD, HTTPPathMatchCRD, ParentReference};
use crate::policy_types::{PolicyStatus, PolicyTargetRef};

// ---- AIProvider ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "AIProvider",
    plural = "aiproviders",
    namespaced,
    status = "AIProviderStatus",
    derive = "Default"
)]
pub struct AIProviderSpec {
    /// API dialect the provider speaks: `anthropic`, `openai`,
    /// `openai-compatible`, `mcp` (Model Context Protocol over Streamable
    /// HTTP) or `mcp-federation` (several MCP providers behind one endpoint
    /// with namespaced tool names). Decides the default credential header
    /// and how usage is read from responses.
    // Defaulted so an object without it is refused on its own, not by
    // failing the list of every AIProvider.
    #[serde(default)]
    pub r#type: String,
    /// Base URL: scheme and host, optional port, no path
    /// (`https://api.anthropic.com`). Not used by `mcp-federation`.
    #[serde(default)]
    pub url: String,
    /// `mcp-federation`: the member servers. Each member's tools appear as
    /// `<name>.<tool>`; `tools/call` on such a name goes to that member.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<AIFederationMemberSpec>,
    /// Where the provider's API key comes from and how it is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<AICredentialSpec>,
    /// `header` pins requests carrying `Mcp-Session-Id` to the endpoint the
    /// session hashes to; `none` load-balances every request. Default
    /// `header` for `mcp`, `none` otherwise.
    #[serde(rename = "sessionAffinity", default, skip_serializing_if = "Option::is_none")]
    pub session_affinity: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIFederationMemberSpec {
    /// Tool-name prefix (letters, digits, `-`, `_`); unique in the federation.
    pub name: String,
    /// The member AIProvider (type `mcp`, same namespace); default: `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Where the member serves MCP; default `/mcp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AICredentialSpec {
    /// A static key in a Secret in the provider's namespace. Exactly one of
    /// `secretRef` and `oauth2`.
    #[serde(rename = "secretRef", default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<AISecretKeyRef>,
    /// A token the controller mints with the OAuth 2.0 client credentials
    /// grant and refreshes before it expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth2: Option<AIOAuth2Spec>,
    /// Header the key is sent in. Defaults per type: `x-api-key` for
    /// anthropic, `authorization` for openai and openai-compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Text placed before the key in the header value. Defaults per type:
    /// empty for anthropic, `Bearer ` for openai and openai-compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

/// `credential.oauth2`: where the token comes from and how the controller
/// authenticates to get it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIOAuth2Spec {
    /// The authorization server's token endpoint. One of `tokenURL` and `issuer`.
    #[serde(rename = "tokenURL", default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// An OpenID issuer whose discovery document names the token endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Secret in the provider's namespace holding the client id and secret.
    #[serde(rename = "clientSecretRef")]
    pub client_secret_ref: AIClientSecretRef,
    /// `ClientSecretBasic` (default) or `ClientSecretPost`.
    #[serde(rename = "authMethod", default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    /// Scopes to ask for; none by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Sent as the `audience` form parameter when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Sent as the `resource` form parameter (RFC 8707) when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIClientSecretRef {
    pub name: String,
    /// Key holding the client id. Default `client_id`.
    #[serde(rename = "idKey", default, skip_serializing_if = "Option::is_none")]
    pub id_key: Option<String>,
    /// Key holding the client secret. Default `client_secret`.
    #[serde(rename = "secretKey", default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
}

/// `AIProvider.status`: conditions, and for a minted credential its state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIProviderStatus {
    #[serde(default)]
    pub conditions: Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<AICredentialStatus>,
}

/// The minted credential as the controller last saw it. Never the token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AICredentialStatus {
    #[serde(rename = "clientID", default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    /// When the last token was fetched (RFC 3339).
    #[serde(rename = "lastFetchTime", default, skip_serializing_if = "Option::is_none")]
    pub last_fetch_time: Option<String>,
    /// When the token held now expires (RFC 3339).
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// The last failure: the OAuth `error` code, an HTTP status or a
    /// transport error. Cleared by the next success.
    #[serde(rename = "lastError", default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Failed fetches since the last success.
    #[serde(rename = "consecutiveFailures", default, skip_serializing_if = "is_zero")]
    pub consecutive_failures: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AISecretKeyRef {
    pub name: String,
    /// Key within the Secret's data. Default `api-key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

// ---- AIRoute ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "AIRoute",
    plural = "airoutes",
    namespaced,
    status = "PolicyStatus",
    derive = "Default"
)]
pub struct AIRouteSpec {
    #[serde(rename = "parentRefs", default)]
    pub parent_refs: Vec<ParentReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostnames: Vec<String>,
    /// The credentials the route accepts; `none: {}` serves it open. A
    /// route without `auth` is not served (`Accepted: False`, reason
    /// `AuthRequired`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AIRouteAuth>,
    #[serde(default)]
    pub rules: Vec<AIRouteRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIRouteAuth {
    /// Portus API keys issued by the ledger (`x-api-key` or
    /// `Authorization: Bearer`). Present, even as `{}`: the route accepts them.
    #[serde(rename = "apiKeys", default, skip_serializing_if = "Option::is_none")]
    pub api_keys: Option<AIApiKeysSpec>,
    /// OAuth bearer tokens (JWTs) from one issuer, verified on the data
    /// plane against the issuer's JWKS, which the controller fetches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<AIJwtSpec>,
    /// No credential: the route is open to anyone who can reach it. Not
    /// combined with any other field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub none: Option<AIAuthNoneSpec>,
    /// A trusted caller (a hub, an orchestrator holding one key for many
    /// users) names the user it acts for in a header; the gateway records
    /// that user as the subject and can budget per subject.
    #[serde(rename = "onBehalfOf", default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<AIOnBehalfOfSpec>,
}

/// `auth.apiKeys`: no settings yet; its presence is the switch.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIApiKeysSpec {}

/// `auth.none`: no settings; its presence opens the route.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIAuthNoneSpec {}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIOnBehalfOfSpec {
    /// Header carrying the user's name; default `x-portus-on-behalf-of`.
    /// Stripped before the request reaches the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Keys whose header is believed, by `name` or `tenant/name`. From any
    /// other key the header is ignored.
    #[serde(rename = "trustedKeys", default)]
    pub trusted_keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIJwtSpec {
    /// The token's `iss`, an `https://` URL; the controller fetches its keys
    /// by OpenID discovery. Exactly one of `issuer` and
    /// `identityProviderRef`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    /// A Portus IdentityProvider instead of `issuer`: its tokens are verified
    /// with the keys the controller holds, with no fetch.
    #[serde(rename = "identityProviderRef", default, skip_serializing_if = "Option::is_none")]
    pub identity_provider_ref: Option<crate::idp_types::IdentityProviderRef>,
    /// The `aud` a token must carry. Required.
    #[serde(default)]
    pub audience: String,
    /// Claim naming the tenant; default `groups` (first entry of an array).
    #[serde(rename = "tenantClaim", default, skip_serializing_if = "Option::is_none")]
    pub tenant_claim: Option<String>,
    /// Claim listing the MCP tools the subject may call (array or
    /// space-separated string), such as `scope` for MCP clients that step up.
    /// Not read unless set.
    #[serde(rename = "toolsClaim", default, skip_serializing_if = "Option::is_none")]
    pub tools_claim: Option<String>,
    /// `Any`: every authenticated subject may call every tool. An MCP route
    /// names one tools source: this, `toolsClaim` or `toolsByGroup`; with
    /// none, every `tools/call` is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<String>,
    /// Scopes MCP clients are told to request (protected-resource metadata
    /// `scopes_supported` and the 401 challenge); default
    /// `[openid, profile, email, groups]`. Dex behind an upstream connector
    /// may need `federated:id` as well.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// Claim listing the subject's groups; default `groups`.
    #[serde(rename = "groupsClaim", default, skip_serializing_if = "Option::is_none")]
    pub groups_claim: Option<String>,
    /// MCP tools granted per group (exact names or `prefix.*`). A subject may
    /// call the union of the tools its groups grant and the tools its tools
    /// claim lists; a subject granted nothing may call no tool.
    #[serde(rename = "toolsByGroup", default, skip_serializing_if = "Option::is_none")]
    pub tools_by_group: Option<std::collections::BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIRouteRule {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<AIRouteMatch>,
    /// Providers in this rule's namespace; weights split traffic.
    #[serde(rename = "providerRefs", default)]
    pub provider_refs: Vec<AIProviderRef>,
    /// Rewrite the path before forwarding, as HTTPRoute's URLRewrite filter:
    /// `ReplaceFullPath` or `ReplacePrefixMatch` against the rule's path
    /// match.
    #[serde(rename = "urlRewrite", default, skip_serializing_if = "Option::is_none")]
    pub url_rewrite: Option<AIUrlRewrite>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIUrlRewrite {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<crate::gateway_types::HTTPPathModifierCRD>,
}

/// One match: every set field must match (AND). A rule with several matches
/// matches when any of them does (OR), as in HTTPRoute.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIRouteMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<HTTPPathMatchCRD>,
    /// The request body's top-level `model`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<AIStringMatch>,
    /// The request body's top-level `stream` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    /// MCP: the JSON-RPC `method` (`tools/call`, `tools/list`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<AIStringMatch>,
    /// MCP: the tool a `tools/call` names (`params.name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<AIStringMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HTTPHeaderMatchCRD>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIStringMatch {
    /// `Exact` (default), `Prefix` or `RegularExpression`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub match_type: Option<String>,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIProviderRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
}

// ---- AIUsagePolicy ----

/// A token budget attached to an AIRoute. The data plane enforces it with
/// grants from the ledger; overrun is bounded by one grant per pod.
#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "AIUsagePolicy",
    plural = "aiusagepolicies",
    namespaced,
    status = "crate::policy_types::PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct AIUsagePolicySpec {
    /// The AIRoute this budget applies to (kind `AIRoute`, same namespace).
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    pub budget: AIBudgetSpec,
    /// `Open` (default) lets requests through while no allowance is held and
    /// the ledger cannot be reached; `Closed` refuses them.
    #[serde(rename = "onLedgerUnavailable", default, skip_serializing_if = "Option::is_none")]
    pub on_ledger_unavailable: Option<String>,
    /// What a spent token budget does instead of refusing.
    #[serde(rename = "onExhausted", default, skip_serializing_if = "Option::is_none")]
    pub on_exhausted: Option<AIOnExhaustedSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIOnExhaustedSpec {
    /// Send the request to this model instead of a 429 (served by the same
    /// provider as the route). Token budgets only.
    #[serde(rename = "fallbackModel")]
    pub fallback_model: String,
    /// Tokens per window the fallback may spend, per subject, on top of the
    /// budget; default a tenth of `budget.tokens`. When this is spent too,
    /// requests are refused.
    #[serde(rename = "overflowTokens", default, skip_serializing_if = "Option::is_none")]
    pub overflow_tokens: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AIBudgetSpec {
    /// Tokens (input + output + cache read + cache creation) per window.
    /// Exactly one of `tokens` and `calls` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    /// Requests that reached the server per window (MCP routes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls: Option<u64>,
    /// `Hourly`, `Daily` or `Monthly`, fixed windows in UTC.
    pub window: String,
    /// Whose counter: `Key` (default), `Subject` (the user behind the call:
    /// the `auth.onBehalfOf` name under its key, else the key or OAuth
    /// subject), `Tenant` or `Route`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per: Option<String>,
}
