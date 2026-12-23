# Portus Compliance and Feature Matrix

What Portus supports, what is planned and what is not. "Supported" means implemented and, where the Gateway API suite has a test, passing it.

---

## 1. Gateway API Conformance

<!-- generated:conformance begin -->

Portus v0.11.2 against Gateway API v1.7.0, experimental channel, run in-cluster on 2026-12-23: **227 passed, 0 failed, 0 skipped** profile results (a test in several profiles counts once in each). Report: [`tests/conformance/conformance-report.yaml`](../tests/conformance/conformance-report.yaml).

| Profile | Core | Extended |
|---|---|---|
| HTTP | 40/40 | 61/61 |
| GRPC | 17/17 | 11/11 |
| TLS | 21/21 | 16/16 |
| TCP | 20/20 | 10/10 |
| UDP | 21/21 | 10/10 |

Extended features claimed: `BackendTLSPolicy`, `BackendTLSPolicySANValidation`, `GatewayAddressEmpty`, `GatewayBackendClientCertificate`, `GatewayFrontendClientCertificateValidation`, `GatewayFrontendClientCertificateValidationInsecureFallback`, `GatewayHTTPListenerIsolation`, `GatewayHTTPSListenerDetectMisdirectedRequests`, `GatewayInfrastructure`, `GatewayPort8080`, `HTTPRoute303RedirectStatusCode`, `HTTPRoute307RedirectStatusCode`, `HTTPRoute308RedirectStatusCode`, `HTTPRouteBackendProtocolH2C`, `HTTPRouteBackendProtocolWebSocket`, `HTTPRouteBackendRequestHeaderModification`, `HTTPRouteBackendTimeout`, `HTTPRouteCORS`, `HTTPRouteDestinationPortMatching`, `HTTPRouteHostRewrite`, `HTTPRouteMethodMatching`, `HTTPRouteNamedRouteRule`, `HTTPRouteParentRefPort`, `HTTPRoutePathRedirect`, `HTTPRoutePathRewrite`, `HTTPRoutePortRedirect`, `HTTPRouteQueryParamMatching`, `HTTPRouteRequestMirror`, `HTTPRouteRequestMultipleMirrors`, `HTTPRouteRequestPercentageMirror`, `HTTPRouteRequestTimeout`, `HTTPRouteResponseHeaderModification`, `HTTPRouteRetryCodes`, `HTTPRouteRetryConnectionError`, `HTTPRouteSchemeRedirect`, `ListenerSet`, `TCPRoute`, `TLSRouteModeMixed`, `TLSRouteModeTerminate`, `UDPRoute`.

Not claimed: `ClusterTrustBundle`, `GatewayAddressRoutability`, `GatewayAddressRoutabilityCluster`, `GatewayListenerFilters`, `GatewayRouteHostnameIntersectionPrecedence`, `GatewayStaticAddresses`, `HTTPRouteBackendURLRewrite`.

Provisional tests passed: `BackendTLSPolicyPreserveForeignStatus`, `GatewayPreserveForeignConditions`, `HTTPRoutePreserveForeignStatus`, `HTTPRouteRetryWithBackendTimeout`, `HTTPRouteRetryWithRequestTimeout`.

<!-- generated:conformance end -->

Each Gateway gets its own dataplane and address, and the suite runs in-cluster against that deployment (`make conformance-run`).

### HTTP Features

These are the request routing and traffic management features defined in the Gateway API HTTPRoute spec. Every core feature is required for conformance; extended features are opt-in declarations.

| Feature | Status | Notes |
|---------|--------|-------|
| Path matching (Exact) | Supported | Core. Case-sensitive exact string match. |
| Path matching (PathPrefix) | Supported | Core. Longest-prefix-wins with proper `/` boundary handling. |
| Path matching (RegularExpression) | Supported | Regex compiled once at config time, not per-request. Regexes starting `^` plus a literal are indexed on hosts with many rules; others are tried in order, so anchor them. |
| Header matching (Exact) | Supported | Core. Case-insensitive header name, exact value. |
| Header matching (RegularExpression) | Supported | Extended. Compiled regex, same as path regex. |
| Method matching | Supported | Extended (`HTTPRouteMethodMatching`). Matches HTTP method (GET, POST, etc.). |
| Query parameter matching (Exact) | Supported | Extended (`HTTPRouteQueryParamMatching`). |
| Query parameter matching (RegularExpression) | Supported | Extended. |
| HTTP redirects (301, 302) | Supported | Core. Scheme, hostname, port, path, status code all configurable. |
| HTTP redirects (303, 307, 308) | Supported | Extended (`HTTPRoute303RedirectStatusCode`, `HTTPRoute307RedirectStatusCode`, `HTTPRoute308RedirectStatusCode`). |
| Path redirect (ReplaceFullPath) | Supported | Extended (`HTTPRoutePathRedirect`). |
| Path redirect (ReplacePrefixMatch) | Supported | Extended (`HTTPRoutePathRedirect`). Handles double-slash and trailing-slash edge cases. |
| Scheme redirect | Supported | Extended (`HTTPRouteSchemeRedirect`). |
| Port redirect | Supported | Extended (`HTTPRoutePortRedirect`). |
| URL rewrite (path) | Supported | Extended (`HTTPRoutePathRewrite`). Both ReplaceFullPath and ReplacePrefixMatch. |
| URL rewrite (hostname) | Supported | Extended (`HTTPRouteHostRewrite`). Rewrites Host header before proxying. |
| Request header modification (add/set/remove) | Supported | Core. Applied before proxying to backend. |
| Response header modification (add/set/remove) | Supported | Extended (`HTTPRouteResponseHeaderModification`). Applied on the response path. |
| Backend request header modification | Supported | Extended (`HTTPRouteBackendRequestHeaderModification`). Per-backend header mutations in weighted splits. |
| Request mirroring (single) | Supported | Extended (`HTTPRouteRequestMirror`). Fire-and-forget async mirror. |
| Request mirroring (multiple) | Supported | Extended (`HTTPRouteRequestMultipleMirrors`). Multiple mirror backends per rule. |
| Request mirroring (percentage) | Supported | Extended (`HTTPRouteRequestPercentageMirror`). Percentage-based sampling. |
| Weighted backend traffic splitting | Supported | Core. Weighted round-robin across multiple backendRefs. Per-backend header mutations supported. |
| Request timeout | Supported | Extended (`HTTPRouteRequestTimeout`). Per-rule timeout on the full request lifecycle. |
| Backend request timeout | Supported | Extended (`HTTPRouteBackendTimeout`). Timeout on the backend connection specifically. |
| Backend protocol H2C | Supported | Extended (`HTTPRouteBackendProtocolH2C`). Forces HTTP/2 cleartext to backend via `appProtocol: kubernetes.io/h2c`. |
| Backend protocol WebSocket | Supported | Extended (`HTTPRouteBackendProtocolWebSocket`). Native WebSocket upgrade via `appProtocol: kubernetes.io/ws`. |
| CORS | Supported | Extended (`HTTPRouteCORS`). Preflight and simple request handling. Configurable origins, methods, headers, credentials, max-age. |
| Retry (`rules[].retry`) | Supported | Extended (`HTTPRouteRetryCodes`, `HTTPRouteRetryConnectionError`). Upstream responses with a listed status, and refused or failed connections, are retried up to `attempts` more times (default 1, `0` disables) before the last response is passed through. `timeouts.request` bounds the whole sequence and `timeouts.backendRequest` each attempt. `backoff` is accepted but not applied (`HTTPRouteRetryBackoff` not claimed). Takes precedence over a `TrafficPolicy` `retry` on the same route. |
| Named route rules | Supported | Extended (`HTTPRouteNamedRouteRule`). |
| Destination port matching | Supported | Extended (`HTTPRouteDestinationPortMatching`). Routes keyed by `host:listener_port` for port-specific routing. |
| ParentRef port binding | Supported | Extended (`HTTPRouteParentRefPort`). Routes bound to specific listener ports via parentRef. |
| Gateway on port 8080 | Supported | Extended (`GatewayPort8080`). Non-standard listener ports. |
| Cross-namespace references (ReferenceGrant) | Supported | Core. Full ReferenceGrant validation for cross-namespace Service and Secret refs. |
| Route precedence | Supported | Core. Exact > Prefix (longest first) > catch-all, with header/method/query as tiebreakers. |

### Core Gateway Features

| Feature | Status | Notes |
|---------|--------|-------|
| GatewayClass | Supported | Controller watches GatewayClass, sets Accepted condition. |
| Gateway (create, update, delete) | Supported | Full reconciliation with status conditions. |
| Listener protocol HTTP | Supported | |
| Listener protocol HTTPS | Supported | TLS termination with cert from Secret. |
| Listener protocol TLS | Supported | Both Passthrough and Terminate modes. |
| Listener protocol TCP | Supported | Raw bidirectional byte proxy. |
| Listener hostname restriction | Supported | Hostname intersection between listener and route hostnames. |
| Gateway status Accepted | Supported | |
| Gateway status Programmed | Supported | |
| Listener status attachedRoutes | Supported | Accurate count per listener. |
| Multiple listeners per Gateway | Supported | Including mixed protocols on different ports. |
| ReferenceGrant | Supported | Dedicated reconciler, enforced on cross-namespace backend and Secret refs. |
| Secret (TLS certificates) | Supported | Secret names watched; the data of referenced Secrets is cached and its cert PEM fed to the dataplane. |
| EndpointSlice resolution | Supported | Watches EndpointSlices for backend IP resolution. |
| Gateway address assignment (`GatewayAddressEmpty`) | Supported | Extended. A `spec.addresses` entry with type `IPAddress`/`Hostname` and no value is assigned by the per-Gateway Service. Unsupported types → `Accepted=False/UnsupportedAddress`. |
| Gateway static addresses | Supported, not claimed | Extended (`GatewayStaticAddresses`). A fixed `IPAddress` becomes the Service's `loadBalancerIP` when the GatewayClass's GatewayParameters set `allowStaticAddresses: true`; otherwise `Programmed=False/AddressNotUsable`. `Programmed` follows what the load balancer assigns (`AddressNotAssigned`, `AddressNotUsable`). The feature is not declared yet: its conformance test needs a LoadBalancer implementation with known usable addresses. |
| GatewayParameters (`infrastructure.parametersRef`, GatewayClass `parametersRef`) | Supported | Implementation-specific. `portus-gateway.dev/v1alpha1` sizes and exposes each Gateway; an unresolved ref → `Accepted=False/InvalidParameters` on the Gateway, and on the GatewayClass for its own ref. See [deployment.md](deployment.md#sizing-and-exposing-each-gateway). |
| Gateway infrastructure propagation | Supported | Extended. `spec.infrastructure.labels/annotations` land on the generated Deployment, Service, PDB and pods, which also carry `gateway.networking.k8s.io/gateway-name`. |
| ListenerSet | Supported | Extended (`ListenerSet`). Listeners contributed by ListenerSet resources, with allowedListeners namespace policy, sibling precedence and ReferenceGrant for cross-namespace cert refs. |
| Listener filters (GEP-5224) | Supported, not claimed | Experimental (v1.7). `ExternalAuth` over HTTP and `ExtensionRef` to a Portus `RequestFilter` on HTTP/HTTPS listeners; gRPC, `forwardBody` and ListenerSet listeners rejected with `UnsupportedValue`. The v1.7.0 suite has no tests for it. See [listener-filters.md](listener-filters.md). |
| Listener isolation | Supported | Extended (`GatewayHTTPListenerIsolation`). Per-listener route tables; the most-specific listener claims a request with no cross-listener fallback. |
| HTTPS misdirected request detection | Supported | Extended (`GatewayHTTPSListenerDetectMisdirectedRequests`). 421 when the SNI-selected listener differs from the Host-selected listener. |
| Frontend client cert validation | Supported | Extended (`GatewayFrontendClientCertificateValidation`, `...InsecureFallback`). `spec.tls.frontend.default` / `perPort` CA ConfigMaps; per-port rustls client verifier, strict or insecure-fallback mode. |
| Backend client certificate | Supported | Extended (`GatewayBackendClientCertificate`). `spec.tls.backend.clientCertificateRef` (TLS Secret) is presented on every TLS connection the Gateway's routes make. |

### GRPC Features

| Feature | Status | Notes |
|---------|--------|-------|
| GRPCRoute (service + method matching) | Supported | Core. Exact match on gRPC service and method names. |
| GRPCRoute header matching | Supported | Core. Same header match semantics as HTTPRoute. |
| GRPCRoute request header modification | Supported | Core. |
| GRPCRoute response header modification | Supported | Core. |
| GRPCRoute named rules | Supported | Provisional (`GRPCRouteNamedRule`), passing. |
| GRPCRoute backend protocol | Supported | Forces HTTP/2 for gRPC backends automatically. |

### TLS Features

| Feature | Status | Notes |
|---------|--------|-------|
| TLSRoute Passthrough | Supported | Core. SNI-based routing, raw TLS forwarded to backend. |
| TLSRoute Terminate | Supported | Extended (`TLSRouteModeTerminate`). TLS decrypted at proxy, TCP proxied to backend. |
| TLSRoute mixed mode | Supported | Extended (`TLSRouteModeMixed`). Passthrough and Terminate listeners on same Gateway. |
| SNI extraction (ClientHello peek) | Supported | Uses rustls Acceptor to parse SNI from ClientHello. |
| SNI multiplexer | Supported | Routes to Passthrough backend, Terminate (the HTTPS service), or TlsTerminate (decrypt + TCP proxy). |
| Wildcard hostname matching | Supported | Both listener hostname and route hostname wildcards. |
| Per-listener scoped routing | Supported | Most-specific listener match first, then route lookup within that listener's scope. |
| Certificate from Secret | Supported | TLS certs loaded from Kubernetes Secrets, updated on reconciliation. |

### TCP Features

| Feature | Status | Notes |
|---------|--------|-------|
| TCPRoute | Supported | Raw bidirectional byte copying; weighted backendRefs; oldest route wins per listener. |
| TCP proxy (L4) | Supported | Runs as a separate async task alongside the HTTP proxy. |

### UDP Features

| Feature | Status | Notes |
|---------|--------|-------|
| Listener protocol UDP | Supported | One socket per UDP listener port on the per-Gateway Service (`protocol: UDP`). |
| UDPRoute | Supported | GATEWAY-UDP profile. Per-client sessions (source address) to weighted backendRefs, replies returned from the Gateway address, idle timeout `UDP_IDLE_TIMEOUT_SECS` (60 s). |

### Mesh Features

| Feature | Status | Notes |
|---------|--------|-------|
| Service mesh (GAMMA) | Not supported | Portus is a north-south gateway, not a service mesh. No sidecar injection, no mesh routing. |

---

## 2. Policy Support Matrix

Policies are CRDs that attach to Gateways, routes and Services (GEP-713: `status.ancestors` per Gateway, `TargetNotFound`); the controller compiles them into the route config and the data plane enforces them on the request path. Field reference and examples: [`policies.md`](policies.md); the AI gateway policies: [`ai-gateway.md`](ai-gateway.md).

### Implemented

| Policy | Targets | Notes |
|--------|---------|-------|
| TrafficPolicy | HTTPRoute, GRPCRoute, AIRoute, Gateway | `timeouts` (request, backendRequest, connect), `retry` (HTTPRouteRetry: attempts, codes; connection failures always), `cors` (HTTPCORSFilter), `rateLimit` (per route or per client IP; limiters survive reloads). A rule's own timeouts, retry and CORS filter take precedence. |
| CircuitBreakerPolicy | HTTPRoute, GRPCRoute, Service | Closed/Open/HalfOpen on consecutive 5xx |
| ConnectionPolicy | Service, HTTPRoute | Max in-flight requests |
| HealthCheckPolicy | Service | Active `GET` probes with thresholds |
| IPAllowlistPolicy | HTTPRoute, GRPCRoute, AIRoute, Gateway | Allow/deny CIDRs, trusted proxies for `X-Forwarded-For` |
| RequestBodySizeLimitPolicy | HTTPRoute, GRPCRoute, AIRoute, Gateway | 413 on `Content-Length` and on streamed bodies |
| BasicAuthPolicy | HTTPRoute, GRPCRoute, AIRoute, Gateway | bcrypt hashes in a Secret, cost ≥ 10 |
| APIKeyAuthPolicy | HTTPRoute, GRPCRoute, AIRoute, Gateway | Header against Secret values |
| JWTAuthPolicy | HTTPRoute, GRPCRoute, Gateway | Bearer JWTs against issuers' JWKS, audiences, claims to headers |
| ExtAuthPolicy | HTTPRoute, GRPCRoute, Gateway | Forward-auth call to an authorization Service; denials passed through |
| AIUsagePolicy | AIRoute | Token or call budgets per key, tenant or route (0.2.4) |
| BackendTLSPolicy | Service | Gateway API v1: CA bundle, hostname and SAN validation; client certificate from `Gateway.spec.tls.backend` |

### Planned

| Policy | Notes |
|--------|-------|
| LoadBalancerPolicy | Round-robin is the default; keyed selection exists for MCP session affinity and will be exposed as a policy |

### Not Planned

| Policy | Notes |
|--------|-------|
| Fault injection | Use a service mesh for chaos testing |
| Request body transformation | An API-gateway pattern outside a Gateway API implementation's role |

---

## 3. Dataplane Capabilities

These are proxy-level features in the dataplane, independent of Gateway API spec compliance.

### Protocol Support

| Capability | Status | Notes |
|------------|--------|-------|
| HTTP/1.1 proxying | Supported | Default upstream protocol. |
| HTTP/2 cleartext (h2c) | Supported | Via `appProtocol: kubernetes.io/h2c` on the backend Service. |
| gRPC proxying | Supported | Forces HTTP/2 with appropriate stream concurrency and keepalive. |
| WebSocket | Supported | Native upgrade handling via `appProtocol: kubernetes.io/ws`. |
| TLS termination | Supported | Certificates from Kubernetes Secrets, loaded via SNI multiplexer. |
| TLS passthrough (SNI routing) | Supported | SNI extracted from ClientHello via rustls Acceptor. |
| mTLS to backends | Supported | `Gateway.spec.tls.backend.clientCertificateRef` (TLS Secret) is presented on every TLS connection the Gateway's routes make (`CompiledConfig.gateway_backend_tls` → `Forward.client_identity`, presented by the upstream connector). |

### Traffic Management

| Capability | Status | Notes |
|------------|--------|-------|
| Weighted traffic splitting | Supported | Weighted round-robin across multiple backendRefs. |
| Request mirroring | Supported | Single, multiple, and percentage-based. Fire-and-forget async. |
| URL rewrite (path + hostname) | Supported | ReplaceFullPath, ReplacePrefixMatch, and hostname rewrite. |
| Request/response header modification | Supported | Add, set, remove operations on both request and response headers. |
| HTTP redirects | Supported | Full control over scheme, host, port, path, status code (301/302/303/307/308). |
| Request timeout | Supported | Per-rule request lifecycle timeout. |
| Backend request timeout | Supported | Per-rule backend connection timeout. |
| Max retries | Supported | The HTTPRoute rule's `retry`, or a `TrafficPolicy` `retry` on the route or its Gateway. |

### Resilience and Security

| Capability | Status | Notes |
|------------|--------|-------|
| Rate limiting (token bucket) | Supported | Per-route, configurable RPS. Limiters preserved across config reloads. |
| Circuit breaker | Supported | Three-state (Closed/Open/HalfOpen). Configurable thresholds and timeout. |
| Connection limiting | Supported | Per-service max concurrent connections. |
| CORS | Supported | Preflight and simple requests. Configurable origins, methods, headers, credentials, max-age. |
| Basic auth | Supported | Bcrypt credential validation, configurable realm. |
| API key auth | Supported | Header-based key validation, O(1) lookup. |
| JWT auth | Supported | JWTAuthPolicy: signature, issuer, audience, expiry; JWKS fetched by the controller; claims to headers. |
| External auth (ExtAuth) | Supported | ExtAuthPolicy: forward-auth over HTTP; gRPC `ext_authz` not yet. |
| IP allowlist/denylist | Supported | `IPAllowlistPolicy`: allow and deny CIDRs, trusted proxy CIDRs for `X-Forwarded-For`. |
| Request body size limit | Supported | `RequestBodySizeLimitPolicy`: `Content-Length` and streamed bodies. |

### Infrastructure

| Capability | Status | Notes |
|------------|--------|-------|
| Zero-downtime config reload | Supported | `ArcSwap` for lock-free atomic config swap. In-flight requests always see a consistent snapshot. |
| Connection pooling (upstream keepalive) | Supported | 1024-connection upstream pool. |
| Load balancing (round-robin) | Supported | Default. |
| Load balancing (keyed / consistent) | Supported for MCP | Rendezvous hashing on `Mcp-Session-Id` for `AIProvider type: mcp`; a general LoadBalancerPolicy is planned. |
| Prometheus metrics | Supported | Exposed on port 9090, reserved on every dataplane (a listener on it is `PortUnavailable`). |
| Health/readiness probes | Supported | Dedicated health port 8081, reserved on every dataplane (a listener on it is `PortUnavailable`). |
| PodDisruptionBudget | Supported | The controller gives every Gateway one; it keeps one pod available when the Gateway has two or more. |

---

## 4. Performance

See the Performance section of the [README](../README.md#performance) and the runs in [`benchmarks/`](../benchmarks/).
