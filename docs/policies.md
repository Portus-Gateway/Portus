# Policies

Portus policies are CRDs in the `portus-gateway.dev` group that attach to a Gateway API
object (GEP-713 policy attachment). The controller compiles them into the route config;
the data plane enforces them on the request path. The only call-out on the request path
is the one an ExtAuthPolicy asks for.

Common rules:

- TrafficPolicy names its targets in `targetRefs`, a list; the other kinds name one in
  `targetRef`. A target is `{group, kind, name, sectionName}` in the policy's own
  namespace. The kinds each policy accepts are listed below. A policy on a `Gateway`
  applies to every route attached to it, including through its ListenerSets, and
  `sectionName` narrows it to the routes served on that listener (attached to the whole
  Gateway or to that section); a policy on a listener beats one on the whole Gateway.
- Two policies of one kind on the same target conflict: the oldest (by
  `creationTimestamp`) applies there and the other reports `Accepted: False`, reason
  `Conflicted`; that is the only way a BasicAuthPolicy, APIKeyAuthPolicy, JWTAuthPolicy
  or ExtAuthPolicy stops applying to its target. A TrafficPolicy with several targets can win on one and
  lose on another.
- A route-level policy overrides a Gateway-level one of the same kind for that route.
  TrafficPolicy goes member by member: a route takes each of `timeouts`, `retry`, `cors`
  and `rateLimit` from its own policy and, where that leaves one out, from its Gateway's.
- Status is GEP-713 `status.ancestors`: one entry per Gateway the policy takes effect
  on, each with `Accepted` (reason `Accepted`, `Invalid`, `Conflicted` or
  `RefNotPermitted`) and `Programmed` (that Gateway's data planes run it). A target that
  does not exist is reported under the target itself with `Accepted: False`, reason
  `TargetNotFound`; one that reaches no Gateway yet, with `Programmed: False`.

The chart installs all CRDs; `kubectl get <plural> -A` lists each kind with its
printer columns.

| Policy | Targets | What it does |
|---|---|---|
| [TrafficPolicy](#trafficpolicy) | HTTPRoute, GRPCRoute, AIRoute, Gateway | Timeouts, retries, CORS and a rate limit |
| [CircuitBreakerPolicy](#circuitbreakerpolicy) | HTTPRoute, GRPCRoute, Service | Stop sending to a backend after consecutive 5xx |
| [ConnectionPolicy](#connectionpolicy) | Service, HTTPRoute | Cap concurrent in-flight requests to a backend |
| [HealthCheckPolicy](#healthcheckpolicy) | Service | Active HTTP health checks on the endpoints |
| [IPAllowlistPolicy](#ipallowlistpolicy) | HTTPRoute, GRPCRoute, AIRoute, Gateway | Allow and deny CIDRs, with trusted proxies |
| [RequestBodySizeLimitPolicy](#requestbodysizelimitpolicy) | HTTPRoute, GRPCRoute, AIRoute, Gateway | 413 above `maxBytes`, streamed bodies included |
| [BasicAuthPolicy](#basicauthpolicy) | HTTPRoute, GRPCRoute, AIRoute, Gateway | HTTP Basic against bcrypt hashes in a Secret |
| [APIKeyAuthPolicy](#apikeyauthpolicy) | HTTPRoute, GRPCRoute, AIRoute, Gateway | A header checked against keys in a Secret |
| [JWTAuthPolicy](#jwtauthpolicy) | HTTPRoute, GRPCRoute, Gateway | Bearer JWTs verified against an issuer's published keys; claims to headers |
| [ExtAuthPolicy](#extauthpolicy) | HTTPRoute, GRPCRoute, Gateway | Ask an authorization service (forward-auth: oauth2-proxy, Authelia, Authentik) |
| [AIUsagePolicy](ai-gateway.md#aiusagepolicy) | AIRoute | Token or call budgets per key, tenant or route |
| BackendTLSPolicy | Service | Gateway API v1: CA bundle and SANs for TLS to a backend. A policy whose CA does not resolve (ConfigMap missing, deleted or of the wrong kind) answers 5xx for the backend; it never falls back to plaintext. |

## TrafficPolicy

```yaml
apiVersion: portus-gateway.dev/v1alpha1
kind: TrafficPolicy
metadata: {name: api-traffic, namespace: apps}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: api}
    - {group: portus-gateway.dev, kind: AIRoute, name: claude}
  timeouts:                          # Gateway API Durations; each optional
    request: 30s                     # the whole exchange, across every retry
    backendRequest: 10s              # each attempt's wait for the response
    connect: 2s
  retry:                             # the Gateway API HTTPRouteRetry shape
    attempts: 2                      # 0–10
    codes: [502, 503]                # optional: also retry these statuses
  cors:                              # the Gateway API HTTPCORSFilter
    allowOrigins: ["https://app.example.com"]   # or ["*"]
    allowMethods: [GET, POST]
    allowHeaders: [content-type, authorization]
    exposeHeaders: [x-request-id]
    allowCredentials: true
    maxAge: 600                      # seconds; default 5
  rateLimit:
    requestsPerSecond: 100
    perClient: true                  # default false: one bucket for the route
```

Set any of the four members; the policy needs at least one.

- **Precedence.** An HTTPRoute rule's own `timeouts`, `retry` and CORS filter take
  precedence over the policy. For timeouts this goes field by field: the policy fills in
  `backendRequest` when the rule sets only `request`. `connect` has no rule-level
  equivalent.
- **Timeouts.** `backendRequest` must not be longer than `request`.
- **Retry.** A failed connection is replayed to another endpoint while attempts remain.
  `codes` also retries those response statuses. Bodies up to 64 KiB are buffered for
  replay; larger bodies get one attempt.
- **CORS.** The gateway answers preflight (`OPTIONS` with
  `Access-Control-Request-Method`) and adds the CORS response headers to other requests.
  An origin not in the list gets no CORS headers.
- **Rate limit.** A token bucket with a burst of one second's worth; over the limit
  answers `429`. `perClient` keys the bucket by client IP (after
  `IPAllowlistPolicy.trustedProxyCIDRs`, if set). Limiters survive config reloads when
  path and rate are unchanged.

TrafficPolicy replaces the TimeoutPolicy, RetryPolicy, CORSPolicy and RateLimitPolicy
kinds of Portus 0.7 and earlier; see the [0.8.0 upgrade notes](deployment.md#upgrading).

## CircuitBreakerPolicy

```yaml
spec:
  targetRef: {group: "", kind: Service, name: payments}
  circuitBreaker:
    failureThreshold: 5            # consecutive 5xx to open
    successThreshold: 2            # consecutive 2xx in half-open to close
    timeoutSecs: 30                # open → half-open
```

Closed, Open (answers `503` without forwarding), HalfOpen (lets requests through and
watches). Without a policy, backend 5xx pass through untouched; passive outlier
ejection of single endpoints is always on and separate from this.

## ConnectionPolicy

```yaml
spec:
  targetRef: {group: "", kind: Service, name: legacy}
  maxConnections: 200
```

Caps in-flight requests to the target; the excess is answered `503`.

## HealthCheckPolicy

```yaml
spec:
  targetRef: {group: "", kind: Service, name: api}
  healthCheck:
    path: /healthz
    intervalSecs: 10
    timeoutSecs: 5
    healthyThreshold: 1
    unhealthyThreshold: 3
```

Each data plane probes every endpoint of the Service with `GET path` on a fresh
connection; `200` is healthy. An endpoint flips after a run of `healthyThreshold` or
`unhealthyThreshold` consecutive results, and only ready endpoints are load-balanced to.
Endpoints start healthy.

## IPAllowlistPolicy

```yaml
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: Gateway, name: edge}
  allowCIDRs: ["10.0.0.0/8", "2001:db8::/32"]
  denyCIDRs: ["10.9.0.0/16"]
  trustedProxyCIDRs: ["10.0.0.0/8"]
```

Deny is checked first, then allow (an empty `allowCIDRs` allows everything not denied).
Refused requests get `403`. With `trustedProxyCIDRs` the client IP is the last
`X-Forwarded-For` hop that is not a trusted proxy; without it, the peer address.

## RequestBodySizeLimitPolicy

```yaml
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: upload}
  maxBytes: 10485760
```

A `Content-Length` above the limit is refused with `413` before the body is read; a
chunked or streamed body that crosses it is cut with `413` and the connection closed.

## BasicAuthPolicy

```yaml
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: admin}
  basicAuth:
    secretRef: {name: admin-users}   # namespace: defaults to the policy's
    realm: Admin                     # default Restricted
```

The Secret's data is `username: bcrypt-hash`, one entry per user (cost ≥ 10; hashes
with a lower cost are rejected). A Secret in another namespace needs a ReferenceGrant there
with `from: {group: portus-gateway.dev, kind: BasicAuthPolicy, namespace: <policy's>}`
and `to: {group: "", kind: Secret}`; the same holds for APIKeyAuthPolicy. A Secret that is
missing, or in another namespace without that grant, does not detach the policy: the
route refuses every request with `401` until it resolves, and the policy reports
`ResolvedRefs: False`, reason `InvalidSecret` or `RefNotPermitted`. The grant is checked on
every compile, so deleting it closes the route; the status follows the Secret and the
grants in its namespace as they change. A missing or wrong credential gets `401` with
`WWW-Authenticate: Basic realm="…"`. Verification is constant-time and bounded to half
the CPUs so a flood of bad passwords cannot starve the proxy.

## APIKeyAuthPolicy

```yaml
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: api}
  apiKey:
    secretRef: {name: api-keys}
    headerName: X-API-Key            # default
```

Every non-empty value in the Secret's data is a valid key (the data keys are labels). An
empty value is never a key: the policy's `ResolvedRefs` message names its label as
skipped. A missing or unknown key gets `401`. This is the plain header check for ordinary routes; AI routes
use the ledger-issued keys described in [ai-gateway.md](ai-gateway.md#keys).

## JWTAuthPolicy

```yaml
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: api}
  jwt:
    providers:
      - issuer: https://dex.example.com      # the tokens' iss claim
        audiences: [api]                     # required; any one
        # jwksUri: https://dex.example.com/keys   # default: OpenID discovery, then <issuer>/keys
        claimToHeaders:
          - {claim: sub, header: X-User}
          - {claim: groups, header: X-Groups}  # arrays are comma-joined
```

Requests need `Authorization: Bearer <token>`. The token must be signed by one of the
issuer's published keys, name that issuer, carry `sub` and an unexpired `exp` (60 s
leeway), not be before its `nbf`, and carry one of `audiences` (required: a policy
without them is not accepted, and a token without a matching `aud` is refused). A missing token
gets `401` with `WWW-Authenticate: Bearer realm="portus"`; a rejected one adds
`error="invalid_token"`. The token is forwarded to the backend unchanged.

A JWTAuthPolicy whose spec is invalid (no providers, an issuer or `jwksUri` that is not an
http(s) URL, a bad `claimToHeaders` entry) reports `Accepted: False`, reason `Invalid`, with
what to fix, and stays on its target: the route refuses every request with `401` until the
spec is fixed.

`claimToHeaders` copies verified claims into request headers. Any copy of those headers
the client sent is removed first, so a backend can trust them. Strings are copied as
they are, numbers and booleans as text, arrays of those comma-joined; objects are skipped.
`Authorization`, `Host` and framing headers cannot be targets.

The controller fetches each issuer's keys (JWKS) and ships them to the data planes in the
config, so data planes never call the issuer. Keys are held per namespace of the object
that names the issuer, and per `jwksUri`: a policy in another namespace naming the same
issuer, with any `jwksUri`, cannot change the keys this namespace's routes trust. A
Portus IdentityProvider's keys serve only objects in its own namespace; elsewhere its
issuer is fetched like any other ([identity-provider.md](identity-provider.md#protecting-a-route-with-the-issuers-tokens)).
Keys are refreshed every five minutes; a rotation reaches the data planes as a config
update. While an issuer's keys cannot be fetched, every token from it is refused (the
route stays closed) and the policy reports `ResolvedRefs: False`, reason
`JWKSUnavailable`, with the failure's class only (`refused`, `answer too large`,
`timed out`, `HTTP 4xx`/`5xx`, `not a valid answer`, `unreachable`); the URL and the
error are in the controller's log. A failed fetch is retried after 10 s, doubling to five
minutes. A failed refresh keeps the keys already fetched. The controller therefore needs
network access to each issuer.

The issuer and `jwksUri` come from users, so every fetch is limited: https only (plain
http only to a Service name ending in `.svc` or `.svc.cluster.local`), at most 1 MiB
read, at most 3 redirects and each to https, never a link-local or cloud metadata address
(`169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, `192.0.0.192`, `fd00:ec2::254`,
`fd20:ce::254`, and these inside IPv6: `::ffff:0:0/96`, `::/96`, NAT64 `64:ff9b::/96`
and `64:ff9b:1::/48`), 10 s per fetch. The controller holds at most 256 key sets, at most
32 for the objects of one namespace. When all 256 are named, a namespace holding fewer
than its fair share (256 over the namespaces holding sets) takes the least recently
fetched set of the namespace holding the most; otherwise a set past a cap is not
fetched, its tokens are refused, and `ResolvedRefs` says which cap.

A route has one authentication policy: when several target it, BasicAuthPolicy wins over
APIKeyAuthPolicy, which wins over JWTAuthPolicy, even when the winner does not resolve
and refuses everything, and whatever level each targets: a BasicAuthPolicy on a Gateway
beats a JWTAuthPolicy on a route served there. A policy left out this way reports
`Accepted: False`, reason `Conflicted`, naming the policy that wins. AIRoutes take OAuth tokens through their
own `auth.jwt` ([ai-gateway.md](ai-gateway.md)).

## ExtAuthPolicy

```yaml
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: dashboard}
  extAuth:
    backendRef: {name: oauth2-proxy, namespace: auth, port: 4180}
    path: /oauth2/auth                 # default /
    timeoutMs: 1000                    # default
    failOpen: false                    # default: 503 when the service cannot answer
    # requestHeaders: [cookie, authorization]   # default: every client header
    responseHeaders: [X-Auth-Request-User, X-Auth-Request-Email]
```

Before forwarding, the data plane sends `GET <path>` to the Service with the client's
headers (all of them, or `requestHeaders`) and `X-Forwarded-Method`, `X-Forwarded-Proto`,
`X-Forwarded-Host`, `X-Forwarded-Uri` and `X-Forwarded-For`, and no body. This is the
forward-auth contract of Traefik's ForwardAuth and nginx's `auth_request`, so oauth2-proxy
(`/oauth2/auth`), Authelia (`/api/authz/forward-auth`) and Authentik's outposts work
unchanged.

- **2xx**: the request is forwarded. The `responseHeaders` the service set are copied into
  the backend request; client copies of them are removed first.
- **Anything else** goes back to the client as it is (status, headers, up to 64 KiB of
  body), so a `302` to a login page or a `401` with its challenge reaches the browser.
- **No answer** (no ready endpoint, connection error, `timeoutMs` passed): `503`, or the
  request is forwarded when `failOpen` is true.

The check runs after the route's own authentication policy (Basic, API key or JWT), so a
route can require a JWT and also ask a service. A Service in another namespace needs a
ReferenceGrant in that namespace with `from: {group: portus-gateway.dev, kind:
ExtAuthPolicy, namespace: <policy namespace>}` and `to: {group: "", kind: Service}`.
Without one the route refuses every request with `500` (it is never left open) and the
policy reports `ResolvedRefs: False`, reason `RefNotPermitted`. An invalid spec (for example
a `path` that does not start with `/`) reports `Accepted: False`, reason `Invalid`, and
also refuses every request with `500` until it is fixed. Connections to the service
are plain HTTP and kept alive.

To ask a service for every request a Gateway listener accepts, before route matching, use
a listener `ExternalAuth` filter ([listener-filters.md](listener-filters.md)).
