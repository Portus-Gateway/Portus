# Listener filters

Gateway API v1.7 (experimental channel) lets a Gateway listener carry request filters that
run on every request the listener accepts, before any route is matched
([GEP-5224](https://gateway-api.sigs.k8s.io/geps/gep-5224/)). Portus supports two
filter types on HTTP and HTTPS listeners: `ExternalAuth` over HTTP, and `ExtensionRef` to
a Portus `RequestFilter`.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: edge}
spec:
  gatewayClassName: portus-gateway
  listeners:
    - name: http
      port: 80
      protocol: HTTP
      filters:
        requests:
          - type: ExternalAuth
            externalAuth:
              protocol: HTTP
              backendRef: {name: authz, port: 8080}
              http:
                path: /check                       # prefix; default none
                allowedHeaders: [Cookie]           # sent besides Authorization
                allowedResponseHeaders: [X-User]   # default: every header of the 200
          - type: ExtensionRef
            extensionRef: {group: portus-gateway.dev, kind: RequestFilter, name: env}
```

## Order

- Filters run in list order, once the listener is chosen and before route matching.
- A filter that refuses the request ends it: later filters and the routes never see it.
- Route matching runs once, on the request as the filters left it, so a header a filter
  sets can choose the route (`matches.headers`).
- The upstream request carries the filters' header changes; a route's own
  `RequestHeaderModifier` applies after them.
- `Host` and `:authority` are never changed, and the listener is not chosen again.

## ExternalAuth

The data plane asks the Service before routing. The check request:

- uses the original method;
- has path `http.path` (trailing `/` dropped) followed by the original path and query;
- carries `Host` (the original host), `Authorization`, `Content-Length: 0` and the
  `allowedHeaders`. No body.

The answer:

- **200**: the request goes on. The `allowedResponseHeaders` the service set replace any
  copy the client sent; a client copy is dropped even when the service sends none, so a
  route can trust them. With no `allowedResponseHeaders`, every header of the 200 is
  copied except `Host`, `Content-Length` and hop-by-hop headers.
- **Anything else** goes back to the client as it is (status, headers, up to 64 KiB of
  body).
- **No answer** (no ready endpoint, connection error, 1 s passed): `503`.

This is the GEP-5224 contract, not the forward-auth contract of
[ExtAuthPolicy](policies.md#extauthpolicy) (`GET` to a fixed path, `X-Forwarded-*`
headers, any 2xx allows). Connections to the Service are plain HTTP and kept alive. A
Service in another namespace needs a ReferenceGrant there `from: {group:
gateway.networking.k8s.io, kind: Gateway, namespace: <gateway namespace>}` and `to:
{group: "", kind: Service}`.

## RequestFilter

`RequestFilter` (`portus-gateway.dev/v1alpha1`) is the target of an `ExtensionRef`, in the
Gateway's namespace. It has exactly one of:

```yaml
apiVersion: portus-gateway.dev/v1alpha1
kind: RequestFilter
metadata: {name: env}
spec:
  setRequestHeader: {name: X-Env, value: canary}   # replaces any client copy
---
apiVersion: portus-gateway.dev/v1alpha1
kind: RequestFilter
metadata: {name: login}
spec:
  jwt:                                             # as in JWTAuthPolicy
    providers:
      - issuer: https://dex.example.com
        audiences: [api]
        claimToHeaders: [{claim: sub, header: X-User}]
```

- `setRequestHeader` cannot set `Host`, `Authorization`, `Content-Length` or hop-by-hop
  headers.
- `jwt` verifies a bearer token exactly as [JWTAuthPolicy](policies.md#jwtauthpolicy)
  does: same fields, keys fetched by the controller, `401` with a `Bearer` challenge when
  the token is missing or rejected, verified claims copied into headers.
- Status: `Accepted` (reason `Invalid` with the error otherwise); a `jwt` filter also
  reports `ResolvedRefs: False`, reason `JWKSUnavailable`, while its issuer's keys cannot
  be fetched.

An edit reaches the data planes as a config update; no Gateway change is needed.

## Status

Problems are reported on the listener, with messages that name the filter
(`filters.requests[1]: ...`):

| Problem | Listener condition | Traffic |
|---|---|---|
| `protocol: GRPC`, `forwardBody.maxSize` above 0, an unknown filter type | `Accepted: False`, `UnsupportedValue` | listener not served |
| An invalid header name, an invalid RequestFilter, a filter that would change `Host`, filters on a non-HTTP listener | `Accepted: False`, `InvalidListenerFilter` | listener not served |
| A missing Service or RequestFilter, a wrong group or kind, no port | `ResolvedRefs: False`, `InvalidListenerFilterRef` | `500` |
| A Service in another namespace without a ReferenceGrant | `ResolvedRefs: False`, `RefNotPermitted` | `500` |

A listener with an unresolved filter answers `500` rather than serve requests unfiltered.

## Not yet supported

- gRPC (`ext_authz`) authorization services, and `forwardBody`.
- TLS to the authorization Service.
- Filters on ListenerSet listeners: such a listener is rejected with `UnsupportedValue`
  rather than served without its filters.
- The `ExternalAuth` HTTPRoute filter. ExtAuthPolicy covers routes.

The v1.7.0 conformance suite has no listener-filter tests yet, so this is not claimed as a
conformance feature.
