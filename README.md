# Portus

A Kubernetes gateway in Rust: the Gateway API, an AI gateway for LLM providers and an MCP gateway
for tool servers, on one data plane.

<!-- badges -->
[![Gateway API Conformance](https://img.shields.io/badge/Gateway%20API-v1.7.0%20%C2%B7%20141%2F141-blue)](https://gateway-api.sigs.k8s.io/)
[![Rust](https://img.shields.io/badge/rust-1.98%2B-orange)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](#license)

## What Portus is

- **A Gateway API implementation.** Gateway API v1.7.0, experimental channel: HTTPRoute, GRPCRoute,
  TLSRoute, TCPRoute, UDPRoute, ListenerSet, BackendTLSPolicy. 141 of 141 conformance tests across
  all five profiles, no skips. The controller compiles the CRDs straight into a protobuf config and
  streams it to the data planes over mTLS gRPC; there is no intermediate proxy config language.
- **An AI gateway.** Point clients that speak the Anthropic Messages or OpenAI chat API at Portus.
  It routes on the request body (`model`, `stream`), swaps the client's key for the provider's,
  meters tokens from JSON and streamed responses, enforces token budgets and issues its own API keys.
- **An MCP gateway.** Model Context Protocol servers over Streamable HTTP sit behind the same
  gateway: routing on the JSON-RPC method and tool, sessions pinned to the server pod that created
  them, per-key tool allow lists, call budgets, and OAuth bearer tokens verified against an issuer
  such as dex.
- **An OpenID Connect provider.** An `IdentityProvider` is an issuer served by your Gateway that
  hands each login to one upstream (Okta, Entra ID, Google, Keycloak); applications register as
  `OIDCClient`s and get their credentials in a Secret. Signing keys are created and rotated by the
  controller and reach the data planes directly, so JWTAuthPolicy verifies the issuer's tokens
  without a fetch. `Agent`s log in with their pods' service-account tokens and can act for a user
  through token exchange, with a kill switch the data planes enforce at once.

Three rules shape the design. The data plane never calls anything on the request path: keys,
budgets and token verification are local lookups against state the ledger pushes in. Config
changes swap atomically (`ArcSwap`), so a reload never drops a connection. And the network stack
is an adapter: everything Portus decides lives in a stack-independent core, served on
[Rama](https://github.com/plabayo/rama).

## Quick Start

From a fresh cluster (kind, k3d or any other, Kubernetes 1.32+) to an HTTP 200, with `kubectl` and Helm
3.8+. This installs the Gateway API CRDs, Portus, an echo backend and a Gateway with a route to it:

<!-- quickstart:install -->
```bash
# 1. Gateway API CRDs, experimental channel (GRPCRoute, TLSRoute, TCPRoute, UDPRoute, ListenerSet)
kubectl apply --server-side --force-conflicts \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml

# 2. Portus: the controller, the GatewayClass `portus-gateway`, Portus's CRDs and the config stream's mTLS material
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.11.2 \
  --namespace portus --create-namespace --wait

# 3. An echo backend, a Gateway listening on 8080 and a route from one to the other
kubectl apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata: {name: echo, namespace: default}
spec:
  selector: {matchLabels: {app: echo}}
  template:
    metadata: {labels: {app: echo}}
    spec:
      containers:
      - name: echo
        image: traefik/whoami:v1.12.0
        args: [--port, "8080"]
        ports: [{containerPort: 8080}]
---
apiVersion: v1
kind: Service
metadata: {name: echo, namespace: default}
spec:
  selector: {app: echo}
  ports: [{port: 8080}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: quickstart, namespace: default}
spec:
  gatewayClassName: portus-gateway
  listeners: [{name: http, protocol: HTTP, port: 8080}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: echo, namespace: default}
spec:
  parentRefs: [{name: quickstart}]
  rules: [{backendRefs: [{name: echo, port: 8080}]}]
EOF
kubectl rollout status deployment/echo --timeout=3m
kubectl wait gateway/quickstart --for=condition=Programmed --timeout=3m
```

The controller gives the Gateway its own dataplane Deployment and a LoadBalancer Service. While the
load balancer is pending the Gateway reports the Service's ClusterIP in `status.addresses`, then the load
balancer's address. With a load balancer (a cloud, k3d on Linux, kind with
[cloud-provider-kind](https://github.com/kubernetes-sigs/cloud-provider-kind), MetalLB), this waits for
that address and asks it:

<!-- quickstart:load-balancer -->
```bash
CLUSTER_IP=$(kubectl get service -l gateway.networking.k8s.io/gateway-name=quickstart -o jsonpath='{.items[0].spec.clusterIP}')
for attempt in $(seq 60); do
  ADDR=$(kubectl get gateway quickstart -o jsonpath='{.status.addresses[0].value}')
  if [ -n "$ADDR" ] && [ "$ADDR" != "$CLUSTER_IP" ] && curl -sS -i --max-time 5 --fail-with-body http://$ADDR:8080/; then break; fi
  sleep 3
done
```

k3d's load balancer addresses are on a Docker network that only a Linux host reaches directly: with k3d
on macOS or Windows, use the port-forward path below. Without a load balancer the Service never gets an
external address and the Gateway keeps reporting its ClusterIP, so forward a local port instead:

<!-- quickstart:port-forward -->
```bash
kubectl port-forward service/$(kubectl get service -l gateway.networking.k8s.io/gateway-name=quickstart \
  -o jsonpath='{.items[0].metadata.name}') 8080:8080 >/dev/null &
curl -sS -i --retry 30 --retry-delay 2 --retry-all-errors http://localhost:8080/
```

Either answers `HTTP/1.1 200 OK` with the echo backend's description of the request. Remove it all with
`kubectl delete gateway/quickstart httproute/echo service/echo deployment/echo` and `helm uninstall portus -n portus`
(Portus's CRDs stay; see [`docs/deployment.md`](docs/deployment.md)).

Images are published to `ghcr.io/portus-gateway/controller`, `dataplane`, `ledger` and `idp` for `linux/amd64`
and `linux/arm64`, signed with cosign and carrying an SBOM; the chart pins the tag matching its version.
Install output names the next steps; every chart value is in [`docs/helm-values.md`](docs/helm-values.md).

## Gateway API

Gateway API **v1.7.0** (`experimental` channel): **141 of 141 conformance tests pass, 0 failures,
0 skips**, run in-cluster against the per-Gateway deployment.

| Profile | Core | Extended |
|---------|------|----------|
| HTTP    | 40/40 | 61/61 |
| GRPC    | 17/17 | 11/11 |
| TLS     | 21/21 | 16/16 |
| TCP     | 20/20 | 10/10 |
| UDP     | 21/21 | 10/10 |


Extended features covered: HTTPRoute method and query matching, request mirroring (multiple and
percentage-based), path and host rewrite, request and response header modification, H2C and
WebSocket backends, destination port matching, request and backend timeouts, redirect status codes,
CORS, ListenerSet, HTTP listener isolation, misdirected-request detection, BackendTLSPolicy with SAN
validation (on HTTPRoute, GRPCRoute and TLSRoute Terminate backends), frontend client certificate
validation, backend client certificates, Gateway infrastructure labels and annotations, TLS
terminate, passthrough and mixed mode, HTTPRoute retry on status codes and connection errors (bounded
by the request timeout), TCPRoute and UDPRoute. Full
[conformance report](tests/conformance/conformance-report.yaml).

### Policies

Portus policies are CRDs that attach to a Gateway, route or Service (GEP-713 policy
attachment); the controller compiles them into the route config and the data plane enforces
them locally. Status reports each policy per Gateway it takes effect on.

| Policy | What it does |
|---|---|
| `TrafficPolicy` | Timeouts, retries, CORS and a token-bucket rate limit, for a Gateway or route |
| `CircuitBreakerPolicy` | Stop sending to a backend after consecutive 5xx |
| `ConnectionPolicy` | Cap in-flight requests to a backend |
| `HealthCheckPolicy` | Active HTTP health checks on the endpoints |
| `IPAllowlistPolicy` | Allow and deny CIDRs, with trusted proxies for `X-Forwarded-For` |
| `RequestBodySizeLimitPolicy` | 413 above `maxBytes`, streamed bodies included |
| `BasicAuthPolicy`, `APIKeyAuthPolicy` | HTTP Basic against bcrypt hashes; a header against keys in a Secret |
| `JWTAuthPolicy` | Bearer JWTs verified against an issuer's keys (fetched by the controller); claims to request headers |
| `ExtAuthPolicy` | Ask an authorization service first (forward-auth: oauth2-proxy, Authelia, Authentik) |
| `AIUsagePolicy` | Token or call budgets on an AIRoute |

Fields, examples and semantics: [`docs/policies.md`](docs/policies.md). Which authentication to use
where (route policies, listener filters, AI keys, OAuth, the identity provider):
[`docs/auth.md`](docs/auth.md). Gateway listener filters (v1.7
experimental: `ExternalAuth` and a `RequestFilter` that sets a header or verifies a JWT,
before route matching): [`docs/listener-filters.md`](docs/listener-filters.md).

## AI gateway

Three CRDs turn a Gateway into a front for LLM providers. Clients keep speaking the provider's
native API; the gateway routes on the body, swaps credentials, meters and enforces. Opt in with
`aiGateway.enabled: true`, which also deploys the **ledger**, the companion service that holds
keys, budgets and usage so the data plane never calls out on the request path.

```yaml
apiVersion: portus-gateway.dev/v1beta1
kind: AIProvider
metadata: {name: anthropic, namespace: llm}
spec:
  type: anthropic
  url: https://api.anthropic.com
  credential: {secretRef: {name: anthropic-key}}
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIRoute
metadata: {name: claude, namespace: llm}
spec:
  parentRefs: [{name: gateway}]
  hostnames: [llm.example.com]
  auth:
    apiKeys: {}
  rules:
  - matches:
    - model: {type: Prefix, value: claude-}
    providerRefs: [{name: anthropic}]
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIUsagePolicy
metadata: {name: daily-cap, namespace: llm}
spec:
  targetRef: {group: portus-gateway.dev, kind: AIRoute, name: claude}
  budget: {tokens: 1000000, window: Daily, per: Key}
```

- **Routing on the body.** A streaming JSON scanner reads `model`, `stream` and `max_tokens` as
  the request arrives and replays the bytes to the provider unchanged; Anthropic and OpenAI SDKs
  put `model` after the prompt, so this matters.
- **Keys.** The ledger issues `portus_sk_…` keys or imports external ones and stores only hashes;
  the data plane checks a key with one hash and one lookup against a pushed snapshot. Keys carry
  `allowed_models` and `allowed_tools` (names or `prefix*`; `["*"]`: any; empty: none), can expire, and are edited in place (`PATCH`) without a
  new key or a restart. Keys are not Kubernetes objects: they are issued and changed through the
  ledger's REST API (`/v1/keys`, behind an admin token), so key material stays out of etcd and
  GitOps repositories.
- **Every route says how it authenticates.** An AIRoute carries `auth` (`apiKeys`, `jwt`, or
  `none: {}` to serve it open); one without it is not served.
- **Who is behind a call.** A hub holding one key for many users names the user in
  `x-portus-on-behalf-of` (`auth.onBehalfOf`, believed from listed keys only); the ledger records
  the user, budgets can be per subject, and the header never reaches the provider. A delegated
  token's rows and refusal events name every agent that acted (`actors`) and the `issuer`.
- **Metering and budgets.** Input, output and cache tokens are read from JSON and SSE responses of
  both dialects. Budgets are local counters per key, subject, tenant or route, reserved before the
  request and settled after, synced with the ledger once a second; every response carries
  `x-portus-tokens-remaining` and `x-portus-request-id`.
- **Usage data.** `/v1/summary` groups by key, subject, model, tool, tenant or route with refusal
  reasons and latency; `/v1/series` gives the same per time bucket; `/export.jsonl` is every row;
  `/v1/limits` is every budget with what is left.
- **MCP federation.** Several MCP servers behind one endpoint as `<server>.<tool>`: the gateway
  merges `tools/list`, routes `tools/call` by prefix and keeps every member session inside the
  client's session id, so no gateway pod holds state. A caller limited to some tools sees only
  those in `tools/list`, federated or not.
- **Refusals in the provider's shape**: 401 `authentication_error`, 403 `permission_error`, 429
  with `Retry-After`. Every refusal is recorded with its reason and the rule behind it.
- **Ordinary policies apply**: `TrafficPolicy`, `IPAllowlistPolicy` and the rest target an
  AIRoute like an HTTPRoute.
- **Claude Code** works unchanged: `ANTHROPIC_BASE_URL=https://llm.example.com ANTHROPIC_API_KEY=portus_sk_… claude`.

## MCP gateway

An MCP server is a provider of `type: mcp`; the transport is Streamable HTTP.

```yaml
apiVersion: portus-gateway.dev/v1beta1
kind: AIProvider
metadata: {name: github-mcp, namespace: tools}
spec:
  type: mcp
  url: http://github-mcp.tools.svc.cluster.local:3001
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIRoute
metadata: {name: mcp, namespace: tools}
spec:
  parentRefs: [{name: gateway}]
  hostnames: [mcp.example.com]
  auth:
    apiKeys: {}
    jwt: {issuer: https://dex.example.com, audience: portus, toolsClaim: scope}
  rules:
  - matches:
    - method: {type: Exact, value: tools/call}
      tool: {type: Prefix, value: github.}
    providerRefs: [{name: github-mcp}]
  - matches:
    - path: {type: PathPrefix, value: /mcp}
    providerRefs: [{name: github-mcp}]
```

- **Routing** on the JSON-RPC `method` and on the tool a `tools/call` names, so one namespace of
  tools can live on one server and the rest elsewhere.
- **Sessions stay on the server pod that created them.** The `Mcp-Session-Id` a client receives
  carries the gateway's tag for that endpoint in front of the server's id; nothing is shared between
  gateway pods and the server never sees the tag. A provider that names a cluster Service follows
  its pod endpoints, not the ClusterIP.
- **Per-key tool allow lists** (`allowed_tools`, exact, `prefix.*` or `*`; empty allows none) and **call budgets**
  (`budget.calls`), with refusals as JSON-RPC errors on 200 so clients keep their session.
- **OAuth.** With `auth.jwt`, bearer tokens from an issuer such as dex are accepted in place of a
  Portus key: the controller fetches the issuer's JWKS, the data plane verifies tokens locally and caches
  them by hash, the subject's groups become the tenant and a scope claim can gate tools. The host
  publishes `/.well-known/oauth-protected-resource`, which is how MCP clients find the login.
- **Claude Code**: `claude mcp add --transport http github https://mcp.example.com/mcp --header "Authorization: Bearer …"`.

Field reference for the three CRDs, the key API and the refusal shapes:
[`docs/ai-gateway.md`](docs/ai-gateway.md). Examples: [`deploy/examples/ai-gateway/`](deploy/examples/ai-gateway/).

## OpenID Connect provider

Enable with `idp.enabled=true`. Authorization code with PKCE, `client_secret_basic` and
`client_secret_post`, browser sessions with `prompt` and `max_age`, userinfo, rotating refresh
tokens that re-check the upstream login on every refresh, revocation and RP-initiated logout. The
OpenID Foundation conformance suite's Basic OP, Config OP and RP-Initiated Logout OP plans pass
(`tests/oidc/run.sh`); Portus is not certified.
Start with [`docs/idp-quickstart.md`](docs/idp-quickstart.md): two apps behind one login on k3d in
10 minutes. Reference: [`docs/identity-provider.md`](docs/identity-provider.md).

## Performance

Measured with the [howardjohn/gateway-api-bench](https://github.com/howardjohn/gateway-api-bench) method on an
AWS `c7a.8xlarge` (32 vCPUs, AMD EPYC 9R14, one thread per core; single-node k3s, pods at MTU 65000): **Portus 0.5.0**
and agentgateway v1.8.1, the fastest gateway in that benchmark's own ranking, against the same backend pods, fortio
in-cluster with one pod per rung. agentgateway logs every request at its default `info` level and Portus logs none, so
agentgateway runs at `warn` here (`deploy/bench/agentgateway.yaml`). Medians of interleaved rounds (three for Portus,
two for agentgateway); per-round values, spread, method and the default-logging numbers are in
[`benchmarks/`](benchmarks/head-to-head-aws-2026-12-09.md). Numbers from one machine are only comparable with each other.

**Traffic** (bare `GET /`; 3 proxy pods each, Portus 2-CPU request, agentgateway unlimited):

| Connections | Portus QPS | agentgateway QPS | | p99, Portus / agentgateway |
|---|---|---|---|---|
| 1 | **14,838** | 9,352 | +59 % | 0.65 / 0.61 ms |
| 64 | **171,097** | 135,171 | +27 % | 1.01 / 1.65 ms |
| 128 | **198,607** | 155,946 | +27 % | 1.95 / 2.26 ms |
| 256 | **226,043** | 171,879 | +32 % | 2.98 / 3.83 ms |

**CPU at a fixed rate** (bare `GET /`, 64 connections, 60 s; proxy CPU of the 3 pods at steady state, median of three
rounds):

| Rate | Portus | agentgateway | |
|---|---|---|---|
| 50,000 QPS | **3.4 cores** (68 µs per request) | 6.1 cores (122 µs) | 1.8× |
| 100,000 QPS | **7.1 cores** (71 µs) | 10.9 cores at 97,500 QPS, its ceiling here (112 µs) | 1.6× per request |

**Payloads** (fortio echo backend, 64 connections, 10 s per rung, all requests `200`; QPS, Portus / agentgateway):

| Response size | Download | Upload (POST, echoed) | HTTPS download | HTTP/2 download |
|---|---|---|---|---|
| 1 KB | **133,403** / 110,215 | **122,621** / 103,107 | **128,882** / 105,491 | **90,234** / 78,939 |
| 16 KB | **107,515** / 93,118 | **67,243** / 59,793 | **101,830** / 86,659 | **74,670** / 67,512 |
| 128 KiB | **59,598** / 57,723 | 25,827 / 25,585 | **51,046** / 46,532 | 32,254 / 31,823 |
| 1 MiB | 12,961 / **14,037** | 16,247 / 16,332 | 11,306 / 11,286 | 6,945 / **7,204** |

Portus leads by 11–22 % at 1 KB and 16 KB and by 3–10 % at 128 KiB over plain HTTP and TLS; at 1 MiB the two are level
over upload and TLS, and agentgateway is ahead on plain-HTTP (8 %) and HTTP/2 (4 %) downloads. agentgateway uses less
memory: peak per proxy pod, Portus 133–173 Mi, agentgateway 57–154 Mi. Portus 0.4.0 and 0.5.0 measure within 1 % of
each other on the same box. The previous run, Portus 0.2.12 vs agentgateway v1.5.0 on the same instance type, is in
[`benchmarks/head-to-head-aws-2026-10-06.md`](benchmarks/head-to-head-aws-2026-10-06.md).

**Control plane at scale** (Portus 0.10.0 release images, one k3d node on a 16 vCPU arm64 host, 2026-12-20):

| Test | Portus 0.10.0 |
|---|---|
| 5,000 HTTPRoutes on 49 Gateways applied at once | all Programmed with 5,000 attached routes in **32 s**; controller peak 4.6 cores, **109 Mi** |
| Route propagation, 200 routes on a 50th Gateway, 5,000 routes present | **108 ms** p50, 123–160 ms p99 per route |
| The same under unrelated churn (Secret and ConfigMap patches, a 20-pod Deployment rolling) | 114 ms p50, 126–127 ms p99 per route; controller under 640 m CPU, 112 Mi |

Details: [`benchmarks/control-plane-scale-0.10.0-2026-12-20.md`](benchmarks/control-plane-scale-0.10.0-2026-12-20.md).

**Control plane and availability** (gateway-api-bench suite, Portus 0.2.2 vs agentgateway on Docker Desktop, 2026-09-10;
the bench catch-all route removed before the attached-routes and propagation tests):

| Test | Portus | agentgateway |
|---|---|---|
| Route propagation, 200 routes | 23 ms per route, controller 107 m CPU / 12 Mi | **14 ms per route**, controller 34 m / 136 Mi |
| Route changes, 60 flips under load | 0 errors in 85,218 requests | 0 errors in 78,562 requests |
| Route scale, 500 pods + routes over 10 min | controller 44 m mean, **21 Mi** | controller **16 m** mean, 172 Mi |
| Backend failover, 1 of 4 endpoints blackholed, no policy | **0.025 % errors** (passive outlier ejection) | 2.0 % errors |
| Backend failover with a Gateway retry policy | **0 errors** | not applicable |

Details: [`benchmarks/head-to-head-aws-2026-12-09.md`](benchmarks/head-to-head-aws-2026-12-09.md) and
[`benchmarks/head-to-head-0.2.2-2026-09-10-k3d.md`](benchmarks/head-to-head-0.2.2-2026-09-10-k3d.md). Reproduce with
`make bench-backend bench-portus bench-traffic-fortio bench-latency-fortio bench-download bench-upload bench-https bench-h2`
and the `bench-*` control-plane targets.


### Network stack

Everything the data plane decides (routing, policies, TLS material, endpoint pools, the SNI mux, the
L4 and UDP proxies, the AI and MCP logic) lives in `portus-dataplane-core` and knows nothing about
the proxy framework underneath. The framework is an adapter that extracts a request's facts, asks
the core for a plan and carries it out. That adapter is [Rama](https://github.com/plabayo/rama) 0.4,
used unpatched with Portus's own upstream connection pool.

Releases up to 0.2.3 ran on Pingora, and up to 0.3.0 the image carried both. On the same machine
Rama measured 3–31 % more throughput on every payload rung and used 2–2.6× less memory
([`benchmarks/rama-vs-pingora-2026-09-15.md`](benchmarks/rama-vs-pingora-2026-09-15.md)), so 0.4.0
dropped Pingora.

## Architecture

```
                 ┌───────────────────────────────────────────┐
                 │               Kubernetes API              │
                 │ Gateway · HTTPRoute · GRPCRoute · TLSRoute │
                 │ TCPRoute · UDPRoute · policies · AIRoute   │
                 │ GatewayParameters · IdentityProvider       │
                 └─────────────────────┬─────────────────────┘
                                       │ watch (leader only)
                 ┌─────────────────────▼─────────────────────┐      ┌──────────────────┐
                 │ portus-controller (2 replicas, 1 leader)  │      │  portus-ledger   │
                 │ reconcilers → ConfigStore → compile_config│      │ keys · budgets · │
                 │ → CompiledConfig (proto), one slice per   │      │ usage            │
                 │ Gateway; signs each dataplane's cert      │      └────────┬─────────┘
                 └─────────────────────┬─────────────────────┘               │ key snapshots, budget
                                       │ gRPC stream, mTLS:                   │ syncs, usage (mTLS,
                                       │ each dataplane gets only its Gateway │ checked per Gateway)
              ┌────────────────────────┼────────────────────────┐            │
              ▼                        ▼                        ▼            │
     ┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐   │
     │ Gateway A       │      │ Gateway B       │      │ Gateway C       │ ◀─┘
     │ dataplane pods  │      │ dataplane pods  │      │ dataplane pods  │
     │ (Rama)          │      │ (Rama)          │      │ (Rama)          │
     └─────────────────┘      └─────────────────┘      └─────────────────┘
```

The **controller** watches Gateway API and Portus CRDs via the kube-rs runtime and provisions a
dataplane Deployment, Service and PodDisruptionBudget per Gateway (sized by `dataplane.*` or a
`GatewayParameters`). Two replicas run by default; the one holding the Lease labels its own pod, the
controller Service selects that label, and the other stands by, Ready. Each resource type has a
dedicated reconciler that updates a shared `ConfigStore`; reconcilers publish store events to each
other instead of polling. On any change the store is compiled into a `CompiledConfig` protobuf
message; each dataplane receives only its own Gateway's slice over gRPC and acknowledges the
content fingerprint it applied, which drives the Gateway's `Programmed` condition.

**Transport identity.** The chart generates a CA. The controller signs each Gateway's dataplanes a
client certificate naming that Gateway (`spiffe://portus/ns/<namespace>/gateway/<name>`), renews it
before expiry, and serves a dataplane only the Gateway its certificate names; the ledger takes usage
and budgets from a Gateway only for its own namespace and the namespaces of AIRoutes attached to it.

The **dataplane** builds route maps keyed by `listener_port:hostname`, binds every listener port
and serves traffic on Rama. Failing endpoints are ejected from load
balancing passively (a connect failure or five consecutive 5xx) and readmitted after a growing
back-off. Route matching follows Gateway API precedence: exact paths before prefix paths, longest
prefix first, header, method and query matches as tiebreakers. Config updates swap atomically via
`ArcSwap`. A dataplane stays Ready while the controller is away and keeps its last config in a
memory-backed cache, so a container restart then is not an outage. On SIGTERM a pod reports not
ready, keeps accepting for 5 s while the Service drops it, then closes its listeners and lets
requests and TCP connections in flight finish before it exits.

The **ledger** (opt-in with the AI gateway) issues keys, keeps budgets as a shared counter the data
planes sync every second and stores usage in SQLite. It pushes
snapshots down and receives usage batches up; it is never on the request path.

**portus-idp** (opt-in, `idp.enabled`) is the OpenID provider behind each `IdentityProvider`.

The **proto schema** (`proto/portus/v1/`) is the contract between them: listeners, routes,
backends, filters, TLS material, JWT keys, AI backends and budgets on the config stream; key
snapshots, budget syncs and usage records on the ledger stream.

## Configuration

### Helm Values

```bash
helm upgrade --install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.11.2 \
  --namespace portus --create-namespace -f my-values.yaml
```

Every value, its default and what it does: [`docs/helm-values.md`](docs/helm-values.md), generated from
the chart's `values.yaml`.

Operations (upgrades, mTLS and CA rotation, sizing, monitoring, troubleshooting):
[`docs/deployment.md`](docs/deployment.md). Authentication: [`docs/auth.md`](docs/auth.md). Policies:
[`docs/policies.md`](docs/policies.md). AI gateway and MCP: [`docs/ai-gateway.md`](docs/ai-gateway.md).
What is supported, planned and not planned: [`docs/compliance-matrix.md`](docs/compliance-matrix.md).
Without Kubernetes (a YAML file, hot reload, ACME certificates): [`docs/standalone.md`](docs/standalone.md).
What an upgrade may change in the `portus-gateway.dev` kinds: [`docs/api-policy.md`](docs/api-policy.md).

### Not yet

- gRPC `ext_authz`: ExtAuthPolicy and the listener `ExternalAuth` filter speak HTTP forward-auth only.
- Listener filters on gRPC listeners and ListenerSet listeners, and `forwardBody`.
- A load-balancing policy: round robin everywhere, except MCP sessions pinned by key.
- Retry backoff: `rules[].retry.backoff` is accepted and not applied.
- Conformance claims for `GatewayStaticAddresses` (implemented; the suite needs a known load balancer
  address pool) and listener filters (the suite has no tests yet).
- Collector headers for tracing from the chart (standalone mode reads them from the environment).
- Service mesh (GAMMA): not planned. Portus is a north-south gateway.

## Building from Source

Requires Rust 1.98+ and protoc.

```bash
cargo build --workspace --release
cargo test --workspace -- --test-threads=1 -q
make build      # controller, dataplane, ledger and idp images
```

Local cluster with [mise](https://mise.jdx.dev/) managing k3d, helm, kubectl, go and protoc:

```bash
make k3d-up     # k3d cluster `portus-local`
make build      # images
make deploy     # Gateway API CRDs, image import, helm install (ClusterIP Services, one pod per Gateway)
```

`tests/docs/quickstart.sh` runs the Quick Start above exactly as written, on the cluster in your
current kubeconfig, and fails unless it ends in a 200. To run it on images you built, give it their
tag: `PORTUS_DEV_TAG=<tag> tests/docs/quickstart.sh load-balancer` (or `port-forward`) installs the
chart from `deploy/helm` with `portus-gateway/controller:<tag>` and `portus-gateway/dataplane:<tag>`
in place of the published chart; import the images into the cluster first.
`tests/docs/troubleshooting.sh` then runs every command in the troubleshooting section of
`docs/deployment.md` against that install. `make values-reference` regenerates
`docs/helm-values.md` after a change to `deploy/helm/values.yaml` (CI fails while they differ), and
`make compliance-matrix` the conformance section of `docs/compliance-matrix.md` after a conformance run.

The workspace contains six crates:

| Crate | Path | Description |
|-------|------|-------------|
| `portus-controller` | `crates/portus-controller` | Kubernetes controller: reconcilers, config store, compiler, gRPC server |
| `portus-dataplane-core` | `crates/portus-dataplane-core` | Network-stack-independent data plane: config receiver, route matching, policies, endpoint pools, TLS material, SNI mux, L4/UDP proxies, AI and MCP logic, metrics |
| `portus-dataplane` | `crates/portus-dataplane` | The data plane binary: the core served on Rama |
| `portus-ledger` | `crates/portus-ledger` | The AI gateway's companion: keys, budgets, usage store |
| `portus-idp` | `crates/portus-idp` | The OpenID provider behind `IdentityProvider`, `OIDCClient` and `Agent` |
| `portus-types` | `crates/portus-types` | Protobuf-generated types and code shared by the others: mTLS, JWKS fetching limits, logging, panic handling |

Release builds use `opt-level = 3`, fat LTO and a single codegen unit, and unwind on panic: a panic while
compiling keeps the last config, and one while serving a request answers 500 and the data plane keeps serving.

### Running Conformance Tests

Conformance runs in-cluster: every Gateway gets its own dataplane and a ClusterIP address that only
pods can reach, so the suite is built into an image and run as a Job.

```bash
make k3d-up build deploy          # cluster, images, chart
make conformance-image            # build + import the runner (Go 1.27)
make conformance-run              # all five profiles; report -> tests/conformance/conformance-report.yaml
make conformance-run CONFORMANCE_RUN='TestConformance/HTTPRouteSimpleSameNamespace$$'
```

## License

Apache-2.0
