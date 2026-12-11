# OpenID Connect provider

Portus can be the OpenID provider your applications log in with. An
`IdentityProvider` is an issuer URL served by your Gateway; each login is handed
to one upstream OpenID provider (Okta, Entra ID, Google, Keycloak, ...), and the
application gets tokens signed by Portus. It replaces a Dex deployment that
federates one upstream.

- Applications register as `OIDCClient` objects in their own namespace; the
  controller writes each confidential client's credentials into a Secret there.
- Signing keys are created and rotated by the controller, so there is nothing
  to generate or mount. Data planes get the public keys directly: a
  `JWTAuthPolicy` naming the issuer verifies its tokens without fetching
  anything.
- `sub` is the upstream's `sub`, unchanged. Groups come from one upstream claim.

Off by default. Enable it with the chart:

```yaml
idp:
  enabled: true
```

This deploys `portus-idp` (one replica, SQLite on a 1 Gi volume for sessions,
codes and issued tokens) in the release namespace.

## Supported

| | |
|---|---|
| Flows | Authorization code. PKCE S256 (required for public clients; on by default for confidential ones) |
| Client authentication | `client_secret_basic`, `client_secret_post`, `none` (public clients) |
| Tokens | RS256. Access token is a JWT (`typ: at+jwt`, RFC 9068), `aud` = `resource` if given, else the client id. ID token with `nonce`, `auth_time`, `at_hash`, `azp` |
| Endpoints | discovery (`/.well-known/openid-configuration`), `/keys`, `/authorize` (GET, POST), `/token`, `/userinfo` (GET, POST) |
| Sessions | Browser session at the issuer: `prompt=none`, `prompt=login`, `max_age`, `id_token_hint` |
| Scopes | `openid`, `profile`, `email`, `address`, `phone`, `groups` |
| Not yet | Refresh tokens, logout endpoints, dynamic registration, request objects (`request_not_supported`), implicit and hybrid flows |

The OpenID Foundation conformance suite's Basic OP and Config OP plans pass
against an IdentityProvider on k3d (`tests/oidc/run.sh`). Portus is not
certified.

## IdentityProvider

IdentityProviders live in the Portus release namespace: they hold the upstream
client secret and own the signing keys. Any other namespace gets
`Accepted=False` with reason `WrongNamespace`.

```yaml
apiVersion: portus-gateway.dev/v1alpha1
kind: IdentityProvider
metadata:
  name: login
  namespace: portus
spec:
  parentRefs:                     # the Gateway serving the issuer
    - name: public
      namespace: gateways
  issuer: https://login.example.com
  upstream:
    oidc:
      issuer: https://example.okta.com
      clientID: 0oa1example
      clientSecretRef:
        name: okta-client
        key: client-secret
      scopes: [openid, profile, email, groups]   # openid is always sent
  claims:
    groups:
      from: groups                # the upstream claim with the user's groups
  tokens:
    accessTTL: 1h                 # default 1h, at most 24h
    idTTL: 1h                     # default 1h, at most 24h
    sessionTTL: 8h                # default 8h, at most 30 days
  allowedClients:
    namespaces:
      from: Selector              # None (default), Same, Selector, All
      selector:
        matchLabels:
          login.example.com/clients: "true"
```

Register `https://login.example.com/callback` as the redirect URI of the
upstream application.

The controller:

- writes an HTTPRoute `idp-<name>` in the release namespace routing the issuer's
  host and path to `portus-idp`. The Gateway's listener must allow routes from
  that namespace and serve HTTPS for the issuer's host.
- keeps the signing keys in the Secret `<name>-signing-keys`. A key signs for
  30 days; its successor is published an hour before it starts signing, and an
  old key stays published until every token it signed has expired.
- sets `Accepted`, `ResolvedRefs` (the upstream client Secret) and `Programmed`.

## OIDCClient

```yaml
apiVersion: portus-gateway.dev/v1alpha1
kind: OIDCClient
metadata:
  name: notes
  namespace: notes
spec:
  identityProviderRef:
    name: login
    namespace: portus
  type: Confidential              # or Public (PKCE, no secret)
  redirectURIs:
    - https://notes.example.com/oauth/callback
  allowedGroups: [notes-users]    # optional: only users in one of these groups
  # requirePKCE: true             # default; Public clients always use PKCE
  # secretName: notes-oidc        # default <name>-oidc
```

The client id is `<namespace>.<name>` (`notes.notes`), also in
`status.clientID`. The Secret `notes-oidc` in the client's namespace holds
`client_id`, `client_secret` (confidential clients) and `issuer`. portus-idp
only ever sees the secret's SHA-256. Delete the Secret's `client_secret` key to
rotate it.

Redirect URIs are matched exactly. `https` with a host; `http` only on
`127.0.0.1`, `[::1]` or `localhost`; public clients may also use a reverse-DNS
custom scheme (`com.example.app:/callback`).

`Accepted=False` reasons: `Invalid`, `IdentityProviderNotFound`, `NotAllowed`
(the IdentityProvider's `allowedClients` does not include this namespace),
`SecretConflict` (the Secret exists and another object owns it).

## Protecting a route with the issuer's tokens

```yaml
apiVersion: portus-gateway.dev/v1alpha1
kind: JWTAuthPolicy
metadata:
  name: notes-api
  namespace: notes
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: notes-api}
  jwt:
    providers:
      - issuer: https://login.example.com
        audiences: [notes.notes]
        claimToHeaders:
          - {claim: sub, header: X-User}
```

The keys come from the IdentityProvider, not from a fetch of `/keys`.

## Security

- Errors before the client and redirect URI are known are shown on a page,
  never redirected. Every authorization response carries `iss` (RFC 9207).
- A login is bound to the browser that started it (a cookie checked on the
  callback), and its state is used once.
- An authorization code is used once; a second use is refused and revokes the
  tokens the first produced.
- A PKCE verifier sent for a code issued without a challenge is refused.
- Session cookies are `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Lax`.
- Session ids and codes are stored as SHA-256 hashes.

## Operating

`portus-idp` serves `/healthz`, `/readyz` (ready once it has read its
configuration) and `/metrics` on port 8081:

| Metric | |
|---|---|
| `portus_idp_logins_total{result}` | Upstream logins: `ok`, `failed`, `upstream_denied`, `unbound` (callback in another browser) |
| `portus_idp_tokens_issued_total` | Token responses |
| `portus_idp_code_replays_total` | Codes presented twice: worth an alert |
| `portus_idp_denials_total{error}` | Refused requests by OAuth error |

Each login is logged with its `sub` and client.

It reads one Secret, `portus-idp-config`, which the controller writes; its Role
allows nothing else.
