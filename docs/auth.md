# Authentication: which to use where

Portus checks credentials in the data plane, against material the controller or the ledger
pushed to it, so no request waits on another service, except the one an external
authorization check asks. This page picks the mechanism; each links to its reference.

| You are protecting | Callers present | Use | Checked against |
|---|---|---|---|
| An HTTPRoute or GRPCRoute for a few people (an admin page, a staging site) | A username and password | [BasicAuthPolicy](policies.md#basicauthpolicy) | bcrypt hashes in a Secret |
| An HTTPRoute or GRPCRoute for machine clients with a static key | A key in a header | [APIKeyAuthPolicy](policies.md#apikeyauthpolicy) | Keys in a Secret |
| An HTTPRoute or GRPCRoute for users or services that hold tokens from an OpenID issuer (Okta, Entra ID, Keycloak, dex, a Portus IdentityProvider) | `Authorization: Bearer <JWT>` | [JWTAuthPolicy](policies.md#jwtauthpolicy) | The issuer's keys, fetched by the controller; `audiences` required |
| A browser app that does no login of its own, or a decision your own service makes | Cookies, headers | [ExtAuthPolicy](policies.md#extauthpolicy) to oauth2-proxy, Authelia, Authentik or your service | One HTTP call per request |
| Every request on a Gateway listener, before any route matches | Bearer JWT, or whatever your service checks | [Listener filters](listener-filters.md): `RequestFilter` `jwt`, or `ExternalAuth` | As the two rows above |
| LLM traffic (an AIRoute) | Portus API keys (`portus_sk_…` or imported) | AIRoute `auth.apiKeys` ([ai-gateway.md](ai-gateway.md#keys)) | Key hashes the ledger pushes; per-key models, tools, expiry and budgets |
| LLM or MCP traffic from users who log in with an OpenID issuer, or MCP clients that discover the login | Bearer JWT | AIRoute `auth.jwt` ([ai-gateway.md](ai-gateway.md#oauth-clients)) | The issuer's keys, fetched by the controller; `audience` required; tools from `toolsByGroup`, `toolsClaim` or `tools: Any` |
| A hub that holds one key and calls for many users | Its key plus `x-portus-on-behalf-of` | AIRoute `auth.onBehalfOf` with `trustedKeys` | The header is believed from listed keys only |
| An AIRoute meant to be open | Nothing | `auth: {none: {}}` | An AIRoute without `auth` is not served |
| Issuing tokens yourself: one login for several apps, agents that act for users | — | [IdentityProvider, OIDCClient, Agent](identity-provider.md) (`idp.enabled`) | Then protect routes with JWTAuthPolicy or `auth.jwt` against its issuer |

## How they combine

- **One authentication policy per route.** When several target a route (directly or on its
  Gateway), BasicAuthPolicy wins over APIKeyAuthPolicy, which wins over JWTAuthPolicy; the
  others report `Accepted: False`, reason `Conflicted`.
- **ExtAuthPolicy runs after** that policy, so a route can require a JWT and also ask a service.
- **Listener filters run before** route matching, on every request the listener accepts.
- **AIRoutes** take keys and OAuth tokens through their own `auth` (with both `apiKeys` and
  `jwt`, either is accepted). BasicAuthPolicy and APIKeyAuthPolicy can also target an AIRoute;
  JWTAuthPolicy and ExtAuthPolicy cannot.

## Failing closed

A check that cannot be made refuses the request; it never lets it through.

- A Basic or API key policy whose Secret is missing, or in another namespace without a
  ReferenceGrant, answers `401` to every request (`ResolvedRefs: False`). Deleting the grant
  closes the route on the next compile.
- An invalid JWTAuthPolicy answers `401`; an invalid ExtAuthPolicy, or one whose Service is
  not granted, answers `500` (`Accepted` or `ResolvedRefs: False`, with what to fix).
- While an issuer's keys cannot be fetched, every token from it is refused
  (`ResolvedRefs: False`, `JWKSUnavailable`).
- An ExtAuthPolicy whose service does not answer gives `503`, unless `failOpen: true`.

[Troubleshooting](deployment.md#a-route-answers-401-or-500-to-every-request) lists the
policies that are closing routes.

## Keys are not Kubernetes objects

Portus API keys for AIRoutes are issued, imported, changed and revoked through the ledger's
REST API (`/v1/keys`, behind the admin token in the Secret
`<release>-portus-gateway-ledger-admin`), not as CRDs. Key material therefore stays out of
etcd, `kubectl get` output and GitOps repositories; the ledger stores only hashes and the
data planes receive only hashes. The keys an APIKeyAuthPolicy checks are different: plain
values in a Secret you manage.

## Inside Portus

You configure nothing here. The controller, the data planes and the ledger always talk
mutual TLS from a CA the chart generates (or `grpcTls.secretName`). Each Gateway's data
planes have their own client certificate naming that Gateway; the controller serves them
only that Gateway's config, and the ledger accepts their budget and usage calls only for
the Gateway's namespace and those of AIRoutes attached to it
([deployment.md](deployment.md#mtls-on-the-config-stream)).
