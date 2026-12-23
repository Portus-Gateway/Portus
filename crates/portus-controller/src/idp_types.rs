//! IdentityProvider and OIDCClient: Portus as an OpenID Connect provider.
//!
//! An IdentityProvider is an issuer that portus-idp serves on a Gateway
//! listener and that hands logins to one upstream OpenID provider (Okta,
//! Keycloak, ...). An OIDCClient registers an application with it; the
//! controller writes the client's id and secret into a Secret next to it.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::gateway_types::ParentReference;

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "IdentityProvider",
    plural = "identityproviders",
    namespaced,
    status = "IdentityProviderStatus",
    derive = "Default"
)]
pub struct IdentityProviderSpec {
    /// The Gateway listeners that serve the issuer.
    #[serde(rename = "parentRefs", default)]
    pub parent_refs: Vec<ParentReference>,
    /// The issuer URL (https), the `iss` of every token. Its host must be
    /// served by one of `parentRefs`.
    pub issuer: String,
    pub upstream: UpstreamSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<ClaimsSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<TokensSpec>,
    /// Which namespaces may register OIDCClients. None by default.
    #[serde(rename = "allowedClients", default, skip_serializing_if = "Option::is_none")]
    pub allowed_clients: Option<AllowedClients>,
    /// Clients that identify themselves by an https URL serving their
    /// metadata (Client ID Metadata Documents, what MCP clients use). Off
    /// unless set.
    #[serde(rename = "clientIDMetadataDocuments", default, skip_serializing_if = "Option::is_none")]
    pub client_id_metadata_documents: Option<ClientMetadataDocumentsSpec>,
    /// Which namespaces may have Agents with this issuer. None by default.
    #[serde(rename = "allowedAgents", default, skip_serializing_if = "Option::is_none")]
    pub allowed_agents: Option<AllowedClients>,
    /// Which namespaces' Agents may act for users (`delegation.enabled`).
    /// None by default; only namespaces allowed Agents at all count.
    #[serde(rename = "allowedDelegation", default, skip_serializing_if = "Option::is_none")]
    pub allowed_delegation: Option<AllowedClients>,
    /// CAs that issue workload (SPIFFE) certificates, such as Kubernetes pod
    /// certificates. Agents that name `spiffeID` workloads log in with a
    /// client certificate issued under one of them.
    #[serde(rename = "workloadCertificates", default, skip_serializing_if = "Option::is_none")]
    pub workload_certificates: Option<WorkloadCertificatesSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct WorkloadCertificatesSpec {
    #[serde(rename = "caCertificateRefs", default)]
    pub ca_certificate_refs: Vec<CaCertificateRef>,
    /// SPIFFE ids outside `/ns/` that Agents in a namespace may claim, such
    /// as certificates for remote sites. None by default: an Agent's
    /// spiffeIDs sit under `/ns/<its namespace>/`.
    #[serde(rename = "spiffeIDPrefixes", default, skip_serializing_if = "Vec::is_empty")]
    pub spiffe_id_prefixes: Vec<SpiffeIdPrefix>,
}

/// Agents in `namespace` may claim SPIFFE ids starting with `prefix`
/// (`spiffe://<trust domain>/<path>/`, not under `/ns/`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SpiffeIdPrefix {
    pub namespace: String,
    pub prefix: String,
}

/// A ConfigMap in the IdentityProvider's namespace (key `ca.crt`), or a
/// ClusterTrustBundle.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CaCertificateRef {
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ClientMetadataDocumentsSpec {
    /// Hosts a client id URL may name: `claude.ai`, `*.example.com` (any
    /// subdomain), or `*` (any public host).
    #[serde(rename = "allowedHosts", default)]
    pub allowed_hosts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamSpec {
    pub oidc: UpstreamOidcSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamOidcSpec {
    pub issuer: String,
    #[serde(rename = "clientID")]
    pub client_id: String,
    /// A Secret in the IdentityProvider's namespace.
    #[serde(rename = "clientSecretRef")]
    pub client_secret_ref: SecretKeyRef,
    /// Scopes asked of the upstream; `openid` is always added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Ask the upstream again on every refresh (default true). Needs the
    /// upstream to issue refresh tokens (Okta: the `offline_access` scope).
    #[serde(rename = "revalidateOnRefresh", default, skip_serializing_if = "Option::is_none")]
    pub revalidate_on_refresh: Option<bool>,
    /// The `aud` the upstream's access token must carry when claims are
    /// read from it; unset, not checked.
    #[serde(rename = "accessTokenAudience", default, skip_serializing_if = "Option::is_none")]
    pub access_token_audience: Option<String>,
    /// Logging out here also ends the user's session at the upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logout: Option<UpstreamLogoutSpec>,
}

/// `upstream.oidc.logout`. The upstream sends the browser back to
/// `<issuer>/logout/callback`: register that with it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamLogoutSpec {
    /// `EndSession`: OpenID RP-Initiated Logout at the upstream's
    /// `end_session_endpoint`.
    #[serde(rename = "type")]
    pub type_: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SecretKeyRef {
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ClaimsSpec {
    /// The upstream claim the issued `groups` claim is copied from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<ClaimFrom>,
    /// Where each standard user claim comes from: `IDToken` (default;
    /// userinfo fills gaps), `AccessToken` or `UserInfo`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sources: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ClaimFrom {
    pub from: String,
    /// Where the claim comes from: `IDToken` (default), `AccessToken`
    /// (providers that add custom claims only to their access tokens, such
    /// as WorkOS JWT templates) or `UserInfo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Lifetimes as Gateway API durations (`1h`, `30m`, `90s`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TokensSpec {
    #[serde(rename = "accessTTL", default, skip_serializing_if = "Option::is_none")]
    pub access_ttl: Option<String>,
    #[serde(rename = "idTTL", default, skip_serializing_if = "Option::is_none")]
    pub id_ttl: Option<String>,
    #[serde(rename = "sessionTTL", default, skip_serializing_if = "Option::is_none")]
    pub session_ttl: Option<String>,
    /// How long a refresh-token family lives from its login. Default 30d.
    #[serde(rename = "refreshTTL", default, skip_serializing_if = "Option::is_none")]
    pub refresh_ttl: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AllowedClients {
    pub namespaces: AllowedNamespaces,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AllowedNamespaces {
    /// `None` (default), `Same`, `Selector` or `All`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// For `Selector`: namespaces carrying all of these labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<LabelSelector>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LabelSelector {
    #[serde(rename = "matchLabels", default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub match_labels: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct IdentityProviderStatus {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "OIDCClient",
    plural = "oidcclients",
    namespaced,
    status = "OIDCClientStatus",
    derive = "Default"
)]
pub struct OIDCClientSpec {
    #[serde(rename = "identityProviderRef")]
    pub identity_provider_ref: IdentityProviderRef,
    /// `Confidential` (default: has a secret) or `Public` (PKCE only).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub client_type: Option<String>,
    #[serde(rename = "redirectURIs")]
    pub redirect_uris: Vec<String>,
    /// Only users in one of these groups may log in; empty = anyone.
    #[serde(rename = "allowedGroups", default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_groups: Vec<String>,
    /// Refuse code requests without PKCE. Default true; always true for a
    /// Public client.
    #[serde(rename = "requirePKCE", default, skip_serializing_if = "Option::is_none")]
    pub require_pkce: Option<bool>,
    /// The Secret Portus writes `client_id`, `client_secret` and `issuer`
    /// into. Default `<name>-oidc`.
    #[serde(rename = "secretName", default, skip_serializing_if = "Option::is_none")]
    pub secret_name: Option<String>,
    /// Where RP-initiated logout may return the browser to (exact match).
    #[serde(rename = "postLogoutRedirectURIs", default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    /// Where portus-idp POSTs a logout token when a user who signed in to
    /// this client logs out (OpenID Connect Back-Channel Logout 1.0): an
    /// absolute `https://` URI without a fragment, or `http://` only to a
    /// Service inside the cluster (`*.svc` or `*.svc.cluster.local`); a host
    /// name, never an IP address. An `https` receiver needs a publicly
    /// trusted certificate unless the chart's `idp.backchannelLogout.caSecret`
    /// names its CA.
    #[serde(rename = "backchannelLogoutURI", default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    /// Hand a logged-in user to an Agent: exchange a user token issued to
    /// this client for one the Agent can exchange to act for the user.
    #[serde(rename = "tokenExchange", default, skip_serializing_if = "Option::is_none")]
    pub token_exchange: Option<ClientTokenExchange>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ClientTokenExchange {
    /// Agents in this client's namespace, by name, or `*` for all of them.
    pub agents: Vec<String>,
}

/// An Agent: a logical agent that workloads (pods, by service account) may
/// be, what its tokens may reach, and whether it may act for users. Several
/// workloads may be one agent.
#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "Agent",
    plural = "agents",
    namespaced,
    status = "AgentStatus",
    derive = "Default"
)]
pub struct AgentSpec {
    #[serde(rename = "identityProviderRef")]
    pub identity_provider_ref: IdentityProviderRef,
    /// Who may be this agent: service accounts or SPIFFE ids in the
    /// Agent's namespace.
    pub workloads: Vec<AgentWorkload>,
    /// Audiences (resources) its tokens may be for. `agent:<ns>/<name>`
    /// lets it hand a delegated token on to that agent.
    pub audiences: Vec<String>,
    /// MCP tools it may call, exact or `prefix.*`, or `["*"]` for any; a
    /// ceiling on what its tokens' scopes grant. Empty or absent: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<AgentDelegation>,
    /// Lifetime of its tokens. Default 5m, at most 1h.
    #[serde(rename = "tokenTTL", default, skip_serializing_if = "Option::is_none")]
    pub token_ttl: Option<String>,
    /// Require a TLS client certificate. An Agent that connects with one
    /// gets tokens bound to it (RFC 8705), so a stolen token is useless
    /// without the certificate's key; this makes that the only way. The
    /// Gateway listener in front of the IdentityProvider must ask for client
    /// certificates (frontend validation), and so must the ones in front of
    /// the resources.
    #[serde(rename = "certificateBound", default, skip_serializing_if = "Option::is_none")]
    pub certificate_bound: Option<bool>,
    /// Kill switch: no new tokens, and data planes refuse its live ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}

/// One way to be the agent: exactly one of the fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AgentWorkload {
    /// A service account in the Agent's namespace; its pods log in with a
    /// projected service-account token.
    #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    /// `spiffe://<trust domain>/ns/<the Agent's namespace>/...`, or an id
    /// under a prefix the IdentityProvider grants the namespace
    /// (`workloadCertificates.spiffeIDPrefixes`): a workload presenting a
    /// client certificate with this URI SAN, issued under the
    /// IdentityProvider's `workloadCertificates`, logs in with it alone.
    #[serde(rename = "spiffeID", default, skip_serializing_if = "Option::is_none")]
    pub spiffe_id: Option<String>,
    /// With spiffeID: certificates issued (NotBefore) before this RFC 3339
    /// time no longer log in, and the Agent's tokens issued before it are
    /// refused. Set it to revoke a stolen or leaked workload key.
    #[serde(rename = "revokedBefore", default, skip_serializing_if = "Option::is_none")]
    pub revoked_before: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AgentDelegation {
    pub enabled: bool,
    /// Only for users in one of these groups; empty: any user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// A delegated token never carries other scopes; empty: no ceiling.
    #[serde(rename = "maxScopes", default, skip_serializing_if = "Vec::is_empty")]
    pub max_scopes: Vec<String>,
    /// Most `act` claims a delegated token may nest. Default 1, at most 5.
    #[serde(rename = "maxDepth", default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    /// Besides the Agent's id, the `aud` values of user tokens it may
    /// exchange: https URLs such as the MCP server URL its clients request
    /// tokens for (RFC 8707). Each belongs to one Agent per
    /// IdentityProvider; the oldest claim wins.
    #[serde(rename = "subjectAudiences", default, skip_serializing_if = "Vec::is_empty")]
    pub subject_audiences: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AgentStatus {
    /// `agent:<namespace>/<name>`, once accepted.
    #[serde(rename = "agentID", default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct IdentityProviderRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct OIDCClientStatus {
    #[serde(rename = "clientID", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}
