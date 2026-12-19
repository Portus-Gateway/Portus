//! Policy CRD types for the portus gateway controller.
//!
//! The policy attachment CRDs under the `portus-gateway.dev` API group,
//! following Gateway API Policy Attachment (GEP-713).

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::store::NamespacedName;

// ---- Shared types ----

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PolicyTargetRef {
    pub group: String,
    pub kind: String, // HTTPRoute, GRPCRoute, Gateway, Service
    pub name: String,
    #[serde(
        rename = "sectionName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub section_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PolicyStatus {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

/// GEP-713 policy status: one entry per Gateway the policy reaches, written
/// by each controller that implements it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PolicyAncestorsStatus {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<crate::gateway_types::PolicyAncestorStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SecretRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

// ---- TrafficPolicy ----

/// How requests to the targeted Gateways and routes are handled: timeouts,
/// retries, CORS and a rate limit. Each member is optional; on a route, a
/// member the route's TrafficPolicy leaves out is taken from its Gateway's.
#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1alpha1",
    kind = "TrafficPolicy",
    plural = "trafficpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct TrafficPolicySpec {
    #[serde(rename = "targetRefs")]
    pub target_refs: Vec<PolicyTargetRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeouts: Option<TrafficTimeouts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<TrafficRetry>,
    /// The Gateway API HTTPCORSFilter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<crate::gateway_types::CORSFilterCRD>,
    #[serde(rename = "rateLimit", default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitSpec>,
}

/// Gateway API Durations (`10s`, `500ms`, `1m30s`). An HTTPRoute rule's own
/// `timeouts` take precedence.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TrafficTimeouts {
    /// The whole request, across every retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// Each attempt's wait for the backend's response.
    #[serde(rename = "backendRequest", default, skip_serializing_if = "Option::is_none")]
    pub backend_request: Option<String>,
    /// Opening the connection to the backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<String>,
}

/// The Gateway API HTTPRouteRetry shape. A failed connection is retried
/// while attempts remain; `codes` also retry those response statuses. An
/// HTTPRoute rule's own `retry` takes precedence.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TrafficRetry {
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RateLimitSpec {
    #[serde(rename = "requestsPerSecond")]
    pub requests_per_second: u32,
    #[serde(rename = "perClient", default)]
    pub per_client: bool,
}

// ---- CircuitBreakerPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "CircuitBreakerPolicy",
    plural = "circuitbreakerpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct CircuitBreakerPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    #[serde(rename = "circuitBreaker")]
    pub circuit_breaker: CircuitBreakerSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CircuitBreakerSpec {
    #[serde(rename = "failureThreshold")]
    pub failure_threshold: u32,
    #[serde(rename = "successThreshold")]
    pub success_threshold: u32,
    #[serde(rename = "timeoutSecs")]
    pub timeout_secs: u32,
}

// ---- ConnectionPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "ConnectionPolicy",
    plural = "connectionpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct ConnectionPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    #[serde(rename = "maxConnections")]
    pub max_connections: u32,
}

// ---- BasicAuthPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "BasicAuthPolicy",
    plural = "basicauthpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct BasicAuthPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    #[serde(rename = "basicAuth")]
    pub basic_auth: BasicAuthSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BasicAuthSpec {
    #[serde(rename = "secretRef")]
    pub secret_ref: SecretRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
}

// ---- APIKeyAuthPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "APIKeyAuthPolicy",
    plural = "apikeyauthpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct APIKeyAuthPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    #[serde(rename = "apiKey")]
    pub api_key: ApiKeySpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ApiKeySpec {
    #[serde(rename = "secretRef")]
    pub secret_ref: SecretRef,
    /// Header name to check for API key. Defaults to "X-API-Key".
    #[serde(
        rename = "headerName",
        default = "default_api_key_header",
        skip_serializing_if = "Option::is_none"
    )]
    pub header_name: Option<String>,
}

// ---- JWTAuthPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "JWTAuthPolicy",
    plural = "jwtauthpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct JWTAuthPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    pub jwt: JwtSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct JwtSpec {
    /// Issuers whose tokens are accepted; a token must verify against one.
    pub providers: Vec<JwtProviderSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct JwtProviderSpec {
    /// The `iss` claim tokens carry, an http(s) URL.
    pub issuer: String,
    /// Accepted `aud` values (any one); at least one is required, and a token
    /// without a matching `aud` is refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    /// Where the issuer publishes its keys; found by OpenID discovery when unset.
    #[serde(rename = "jwksUri", default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Claims copied into request headers for the backend.
    #[serde(rename = "claimToHeaders", default, skip_serializing_if = "Vec::is_empty")]
    pub claim_to_headers: Vec<ClaimToHeader>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ClaimToHeader {
    pub claim: String,
    pub header: String,
}

// ---- RequestFilter ----

/// The target of a Gateway listener filter's `extensionRef` (GEP-5224):
/// a pre-routing step that runs before route matching. Exactly one of
/// `setRequestHeader` and `jwt` is set.
#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1alpha1",
    kind = "RequestFilter",
    plural = "requestfilters",
    namespaced,
    status = "PolicyStatus",
    derive = "Default"
)]
pub struct RequestFilterSpec {
    /// Set a request header (not `Host`) before routes are matched.
    #[serde(rename = "setRequestHeader", default, skip_serializing_if = "Option::is_none")]
    pub set_request_header: Option<SetRequestHeaderSpec>,
    /// A bearer token must verify against one provider; its claims become
    /// request headers that routes can match on. Refused with 401 otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<JwtSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SetRequestHeaderSpec {
    pub name: String,
    pub value: String,
}

// ---- ExtAuthPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "ExtAuthPolicy",
    plural = "extauthpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct ExtAuthPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    #[serde(rename = "extAuth")]
    pub ext_auth: ExtAuthSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ExtAuthSpec {
    /// The authorization Service.
    #[serde(rename = "backendRef")]
    pub backend_ref: ServiceBackendRef,
    /// Path of the check request; `/` when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// How long to wait for a decision; 1000 when unset.
    #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
    /// Allow requests when the service cannot answer.
    #[serde(rename = "failOpen", default)]
    pub fail_open: bool,
    /// Client headers sent to the service; all when empty.
    #[serde(rename = "requestHeaders", default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<String>,
    /// Service response headers copied into the backend request on a 2xx.
    #[serde(rename = "responseHeaders", default, skip_serializing_if = "Vec::is_empty")]
    pub response_headers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ServiceBackendRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub port: u16,
}

fn default_api_key_header() -> Option<String> {
    Some("X-API-Key".to_string())
}

// ---- IPAllowlistPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "IPAllowlistPolicy",
    plural = "ipallowlistpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct IPAllowlistPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    /// CIDRs to allow (e.g., ["10.0.0.0/8", "192.168.1.0/24"]). If non-empty, only these are allowed.
    #[serde(rename = "allowCIDRs", default)]
    pub allow_cidrs: Vec<String>,
    /// CIDRs to deny (e.g., ["10.0.0.5/32"]). Deny takes precedence over allow.
    #[serde(rename = "denyCIDRs", default)]
    pub deny_cidrs: Vec<String>,
    /// CIDRs of trusted proxies/LBs for X-Forwarded-For client IP extraction.
    #[serde(rename = "trustedProxyCIDRs", default)]
    pub trusted_proxy_cidrs: Vec<String>,
}

// ---- RequestBodySizeLimitPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "RequestBodySizeLimitPolicy",
    plural = "requestbodysizelimitpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct RequestBodySizeLimitPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    /// Maximum request body size in bytes. Requests exceeding this get 413.
    #[serde(rename = "maxBytes")]
    pub max_bytes: u64,
}

// ---- HealthCheckPolicy ----

#[derive(CustomResource, Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1beta1",
    kind = "HealthCheckPolicy",
    plural = "healthcheckpolicies",
    namespaced,
    status = "PolicyAncestorsStatus",
    derive = "Default"
)]
pub struct HealthCheckPolicySpec {
    #[serde(rename = "targetRef")]
    pub target_ref: PolicyTargetRef,
    #[serde(rename = "healthCheck")]
    pub health_check: HealthCheckSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct HealthCheckSpec {
    /// HTTP path to probe (e.g., "/healthz")
    #[serde(default)]
    pub path: String,
    /// Interval between probes in seconds. Default: 10.
    #[serde(rename = "intervalSecs", default = "default_hc_interval")]
    pub interval_secs: u32,
    /// Probe timeout in seconds. Default: 5.
    #[serde(rename = "timeoutSecs", default = "default_hc_timeout")]
    pub timeout_secs: u32,
    /// Consecutive successes to mark healthy. Default: 1.
    #[serde(rename = "healthyThreshold", default = "default_hc_healthy")]
    pub healthy_threshold: u32,
    /// Consecutive failures to mark unhealthy. Default: 3.
    #[serde(rename = "unhealthyThreshold", default = "default_hc_unhealthy")]
    pub unhealthy_threshold: u32,
}

fn default_hc_interval() -> u32 { 10 }
fn default_hc_timeout() -> u32 { 5 }
fn default_hc_healthy() -> u32 { 1 }
fn default_hc_unhealthy() -> u32 { 3 }

// ---- GatewayParameters ----

/// How the dataplane of a Gateway is sized and exposed. Named by a
/// GatewayClass `parametersRef` (defaults for its Gateways) or a Gateway's
/// `infrastructure.parametersRef` (override). A field left out falls through
/// to the next level: Gateway, then GatewayClass, then the chart's values.
/// Placement and exposure (`nodeSelector`, `tolerations`,
/// `service.annotations`, `service.loadBalancerClass`,
/// `service.externalTrafficPolicy`, `allowStaticAddresses`,
/// `allowGatewayExposureAnnotations`) are the operator's: only GatewayClass
/// parameters may set them. A Gateway's `service.type` may only narrow the
/// class's (LoadBalancer, then NodePort, then ClusterIP).
#[derive(CustomResource, Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "portus-gateway.dev",
    version = "v1alpha1",
    kind = "GatewayParameters",
    plural = "gatewayparameters",
    namespaced,
    derive = "Default"
)]
pub struct GatewayParametersSpec {
    /// Fixed dataplane replicas. Not together with `autoscaling`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<i32>,
    /// A HorizontalPodAutoscaler instead of fixed replicas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoscaling: Option<GatewayAutoscaling>,
    /// The dataplane container's requests and limits, replacing the chart's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<k8s_openapi::api::core::v1::ResourceRequirements>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<GatewayServiceParameters>,
    #[serde(rename = "nodeSelector", default, skip_serializing_if = "Option::is_none")]
    pub node_selector: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerations: Option<Vec<k8s_openapi::api::core::v1::Toleration>>,
    /// Honour a Gateway's static `spec.addresses` (its Service's load
    /// balancer IP). Off unless set: a Gateway owner could otherwise claim
    /// another tenant's address.
    #[serde(rename = "allowStaticAddresses", default, skip_serializing_if = "Option::is_none")]
    pub allow_static_addresses: Option<bool>,
    /// Let a Gateway's `infrastructure.annotations` under load balancer and
    /// IP prefixes (MetalLB, cloud LB, external-dns, ...) reach its Service.
    /// Off unless set: they would let a Gateway owner pick its exposure.
    #[serde(rename = "allowGatewayExposureAnnotations", default, skip_serializing_if = "Option::is_none")]
    pub allow_gateway_exposure_annotations: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayAutoscaling {
    #[serde(rename = "minReplicas")]
    pub min_replicas: i32,
    #[serde(rename = "maxReplicas")]
    pub max_replicas: i32,
    /// Average CPU utilisation (percent of the request) the HPA aims for.
    #[serde(rename = "targetCPUUtilizationPercentage")]
    pub target_cpu_utilization_percentage: i32,
}

/// The per-Gateway Service. Each field overrides on its own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayServiceParameters {
    /// ClusterIP, NodePort or LoadBalancer.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    /// Replaces the chart's Service annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<std::collections::BTreeMap<String, String>>,
    #[serde(rename = "loadBalancerClass", default, skip_serializing_if = "Option::is_none")]
    pub load_balancer_class: Option<String>,
    /// Cluster or Local.
    #[serde(rename = "externalTrafficPolicy", default, skip_serializing_if = "Option::is_none")]
    pub external_traffic_policy: Option<String>,
}

// ---- Conflict resolution ----

/// Determines if the existing policy wins over a new policy targeting the same resource.
/// Oldest creation_timestamp wins; ties broken by namespace/name alphabetically.
pub fn is_policy_winner(
    existing_timestamp: &Option<Time>,
    existing_key: &NamespacedName,
    new_timestamp: &Option<Time>,
    new_key: &NamespacedName,
) -> bool {
    match (existing_timestamp, new_timestamp) {
        (Some(e), Some(n)) => {
            if e.0 == n.0 {
                existing_key.to_string() <= new_key.to_string()
            } else {
                e.0 < n.0
            }
        }
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => existing_key.to_string() <= new_key.to_string(),
    }
}

#[cfg(test)]
mod crd_manifest_tests {
    use super::*;
    use crate::ai_types::{AIProvider, AIRoute, AIUsagePolicy};
    use crate::idp_types::{Agent, IdentityProvider, OIDCClient};
    use kube::Resource;

    /// (kind, version) the controller watches, for every Portus CRD.
    fn watched() -> Vec<(String, String)> {
        macro_rules! of {
            ($($t:ty),*) => { vec![$((<$t as Resource>::kind(&()).to_string(), <$t as Resource>::version(&()).to_string())),*] };
        }
        of!(TrafficPolicy, CircuitBreakerPolicy, ConnectionPolicy, BasicAuthPolicy, APIKeyAuthPolicy, JWTAuthPolicy,
            ExtAuthPolicy, IPAllowlistPolicy, RequestBodySizeLimitPolicy, HealthCheckPolicy, AIProvider, AIRoute,
            AIUsagePolicy, RequestFilter, IdentityProvider, OIDCClient, Agent, GatewayParameters)
    }

    /// The chart's CRD manifests with the `crds.install` guard stripped.
    fn manifests() -> Vec<(String, serde_json::Value)> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/helm/templates/crds");
        let mut out: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|path| {
                let text = std::fs::read_to_string(&path).unwrap();
                let body: String = text.lines().filter(|l| !l.trim_start().starts_with("{{")).collect::<Vec<_>>().join("\n");
                (path.file_name().unwrap().to_string_lossy().into_owned(), serde_saphyr::from_str(&body).unwrap())
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The controller writes GEP-713 `status.ancestors` on every policy kind;
    /// a schema that still described `conditions` would have the API server
    /// prune it and the status would silently stay empty. Policies on a
    /// Gateway reach the routes under it, so they are labelled Inherited.
    #[test]
    fn policy_crds_describe_ancestor_status_and_their_attachment() {
        for (file, crd) in manifests() {
            let kind = crd["spec"]["names"]["kind"].as_str().unwrap().to_string();
            if !kind.ends_with("Policy") {
                continue;
            }
            for version in crd["spec"]["versions"].as_array().unwrap() {
                let status = &version["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"];
                assert!(status.get("ancestors").is_some(), "{file}: status.ancestors");
                assert!(status.get("conditions").is_none(), "{file}: no top-level status.conditions");
                for column in version["additionalPrinterColumns"].as_array().into_iter().flatten() {
                    let path = column["jsonPath"].as_str().unwrap();
                    assert!(!path.starts_with(".status.conditions"), "{file}: printer column {path}");
                }
                let targets = &version["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"];
                let kinds = targets.get("targetRefs").map(|t| &t["items"]).or(targets.get("targetRef")).unwrap()["properties"]["kind"]["enum"].clone();
                let on_gateway = kinds.as_array().unwrap().iter().any(|k| k == "Gateway");
                let label = &crd["metadata"]["labels"]["gateway.networking.k8s.io/policy"];
                assert_eq!(label, if on_gateway { "Inherited" } else { "Direct" }, "{file}");
            }
        }
    }

    /// R-11: every JWT surface requires its audience in the schema, so the
    /// API server refuses an object that leaves it out (and an AIRoute's
    /// `auth` can say `none` instead of being open by omission).
    #[test]
    fn jwt_audiences_are_required_by_the_schema() {
        let manifests = manifests();
        let versions = |file: &str| -> Vec<serde_json::Value> {
            let crd = &manifests.iter().find(|(f, _)| f == file).unwrap_or_else(|| panic!("{file}")).1;
            crd["spec"]["versions"].as_array().unwrap().iter().map(|v| v["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"].clone()).collect()
        };
        let required = |schema: &serde_json::Value, field: &str| schema["required"].as_array().is_some_and(|r| r.iter().any(|f| f == field));
        for file in ["jwtauthpolicy.yaml", "requestfilter.yaml"] {
            for spec in versions(file) {
                let provider = &spec["jwt"]["properties"]["providers"]["items"];
                assert!(required(provider, "audiences"), "{file}: providers[].audiences required");
                assert_eq!(provider["properties"]["audiences"]["minItems"], 1, "{file}");
                assert_eq!(provider["properties"]["audiences"]["items"]["minLength"], 1, "{file}");
            }
        }
        for spec in versions("airoute.yaml") {
            let jwt = &spec["auth"]["properties"]["jwt"];
            assert!(required(jwt, "audience"), "airoute.yaml: auth.jwt.audience required");
            assert_eq!(jwt["properties"]["audience"]["minLength"], 1);
            assert_eq!(spec["auth"]["properties"]["none"]["type"], "object", "airoute.yaml: auth.none");
        }
    }

    /// Every CRD stores the version the controller watches; a promoted one
    /// still serves the deprecated v1alpha1 with the same schema, so objects written
    /// before the promotion keep working without a conversion webhook.
    #[test]
    fn chart_crds_store_the_watched_version_and_serve_v1alpha1_unchanged() {
        let watched = watched();
        let manifests = manifests();
        assert_eq!(manifests.len(), watched.len(), "one manifest per CRD type");
        for (file, crd) in &manifests {
            let kind = crd["spec"]["names"]["kind"].as_str().unwrap();
            let (_, version) = watched.iter().find(|(k, _)| k == kind).unwrap_or_else(|| panic!("{file}: no Rust type for {kind}"));
            assert_eq!(crd["metadata"]["annotations"]["helm.sh/resource-policy"], "keep", "{file}");
            let versions = crd["spec"]["versions"].as_array().unwrap();
            let storage: Vec<_> = versions.iter().filter(|v| v["storage"] == true).collect();
            assert_eq!(storage.len(), 1, "{file}");
            assert_eq!(storage[0]["name"], version.as_str(), "{file}: stores what the controller watches");
            assert_eq!(storage[0]["served"], true, "{file}");
            if version == "v1alpha1" {
                // A kind that has not been promoted yet stores v1alpha1 itself.
                assert_eq!(versions.len(), 1, "{file}");
                continue;
            }
            let alpha = versions.iter().find(|v| v["name"] == "v1alpha1").unwrap_or_else(|| panic!("{file}: v1alpha1 dropped"));
            assert_eq!(alpha["served"], true, "{file}");
            assert_eq!(alpha["deprecated"], true, "{file}");
            assert_eq!(alpha["schema"], storage[0]["schema"], "{file}: no conversion webhook, so the schemas must match");
            assert_eq!(alpha["subresources"], storage[0]["subresources"], "{file}");
        }
    }
}
