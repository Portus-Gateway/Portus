# OpenID Connect provider

New to this? [Quickstart: two apps behind one login](idp-quickstart.md) walks
through every object on this page on a local cluster.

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
codes and issued tokens) in the release namespace. For more than one replica,
see [Storage](#storage).

## Supported

| | |
|---|---|
| Flows | Authorization code, refresh token. PKCE S256 (required for public clients; on by default for confidential ones). Without a browser: client credentials, token exchange (RFC 8693) and JWT bearer with an ID-JAG (see [Agents and services](#agents-and-services)) |
| Client authentication | `client_secret_basic`, `client_secret_post`, `none` (public clients and Client ID Metadata Document clients); Agents: a Kubernetes service-account token as a JWT client assertion (RFC 7523), or a workload certificate with a SPIFFE id (`tls_client_auth`, RFC 8705) |
| Sender-constrained tokens | Certificate-bound access tokens (RFC 8705, `cnf.x5t#S256`) for Agents that connect with a TLS client certificate; the data planes check the binding on every request |
| Clients | `OIDCClient`s, and (opt-in) clients identified by a metadata-document URL, as MCP clients are |
| Tokens | RS256. Access token is a JWT (`typ: at+jwt`, RFC 9068), `aud` = `resource` if given, else the client id. ID token with `nonce`, `auth_time`, `at_hash`, `azp`, `sid` |
| Endpoints | discovery (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`), `/keys`, `/authorize` (GET, POST), `/token`, `/userinfo` (GET, POST), `/revoke` (RFC 7009), `/logout` (RP-Initiated Logout, GET, POST), `/consent` |
| Logout | RP-Initiated Logout; Back-Channel Logout (`backchannelLogoutURI`) with `sid` |
| Resource indicators | `resource` (RFC 8707) on authorize and token: an absolute URI without a fragment; it becomes the access token's `aud` |
| Sessions | Browser session at the issuer: `prompt=none`, `prompt=login`, `max_age`, `id_token_hint` |
| Scopes | `openid`, `profile`, `email`, `address`, `phone`, `groups`, `offline_access` |
| Not yet | Dynamic client registration (RFC 7591; superseded for MCP by metadata documents), request objects (`request_not_supported`), front-channel logout, implicit and hybrid flows |

The OpenID Foundation conformance suite's Basic OP, Config OP,
RP-Initiated Logout OP and Back-Channel Logout OP plans pass
against an IdentityProvider on k3d (`tests/oidc/run.sh`). Portus is not
certified.

IdentityProvider, OIDCClient and Agent are `portus-gateway.dev/v1beta1`.
`v1alpha1` is still served, with the same schema and a deprecation warning,
until the next release.

## IdentityProvider

IdentityProviders live in the Portus release namespace: they hold the upstream
client secret and own the signing keys. Any other namespace gets
`Accepted=False` with reason `WrongNamespace`.

```yaml
apiVersion: portus-gateway.dev/v1beta1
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
      scopes: [openid, profile, email, groups, offline_access]   # openid is always sent
      revalidateOnRefresh: true   # default: each refresh asks the upstream again
      # issuer: https, or plain http only to a Service in the cluster (*.svc).
      # A private CA: set the chart's idp.upstream.caSecret.
  claims:
    groups:
      from: groups                # the upstream claim with the user's groups
      source: IDToken             # or AccessToken (WorkOS) or UserInfo; see below
    sources:                      # optional: any standard claim, same choices
      email: IDToken
  tokens:
    accessTTL: 1h                 # default 1h, at most 24h
    idTTL: 1h                     # default 1h, at most 24h
    sessionTTL: 8h                # default 8h, at most 30 days
    refreshTTL: 720h              # a refresh-token family's life: default 30 days, at most 90
  allowedClients:
    namespaces:
      from: Selector              # None (default), Same, Selector, All
      selector:
        matchLabels:
          login.example.com/clients: "true"
  clientIDMetadataDocuments:      # optional: MCP clients, see below
    allowedHosts: [claude.ai, "*.example.com"]
  allowedAgents:                  # which namespaces may have Agents: None by default
    namespaces:
      from: Selector
      selector:
        matchLabels:
          login.example.com/agents: "true"
  allowedDelegation:              # which of those may act for users: None by default
    namespaces:
      from: Same
```

Register `https://login.example.com/callback` as the redirect URI of the
upstream application.

Users' claims come from the upstream's ID token, with its userinfo filling
in what the ID token lacks. Each claim can name another source instead:
`claims.groups.source`, and `claims.sources.<claim>` for the standard claims
(`email`, `name`, `phone_number`, ...), each `IDToken` (default),
`AccessToken` or `UserInfo`. A claim with a source comes only from there: if
the source lacks it, the user does not have it.

`AccessToken` is for providers that add custom claims only to their access
token: WorkOS, for example, puts the claims of its JWT template there and
keeps the ID token to `sub`, `name` and `email`. portus-idp reads the
upstream's access token at login and at every refresh. It must be a JWT the
upstream signed (issuer and signature are checked) naming the same `sub` as
the ID token. Its audience is checked only when
`upstream.oidc.accessTokenAudience` names it (WorkOS: the environment's
client id), since the token comes straight from the upstream's token
endpoint. Do not add `groups` to `upstream.scopes` for a provider that
rejects unknown scopes.

With the `groups` scope, groups appear in the ID token and userinfo, and in
the access tokens portus-idp issues (including the ones Agents get when they
act for a user), so a resource server can authorize on them without calling
userinfo.

The controller:

- writes an HTTPRoute `idp-<name>` in the release namespace routing the issuer's
  host and path to `portus-idp`. The Gateway's listener must allow routes from
  that namespace and serve HTTPS for the issuer's host.
- keeps the signing keys in the Secret `<name>-signing-keys`, with the AES key
  portus-idp encrypts the upstream's refresh tokens with (`token.key`). A key signs for
  30 days; its successor is published an hour before it starts signing, and an
  old key stays published until every token it signed has expired.
- sets `Accepted`, `ResolvedRefs` (the upstream client Secret) and `Programmed`.

## OIDCClient

```yaml
apiVersion: portus-gateway.dev/v1beta1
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
  postLogoutRedirectURIs:         # optional: where /logout may send the user back
    - https://notes.example.com/logged-out
  backchannelLogoutURI: https://notes.example.com/backchannel-logout  # optional: see Revocation and logout
  allowedGroups: [notes-users]    # optional: only users in one of these groups
  # requirePKCE: true             # default; Public clients always use PKCE
  # secretName: notes-oidc        # default <name>-oidc
```

The client id is `<namespace>.<name>` (`notes.notes`), also in
`status.clientID`. The Secret `notes-oidc` in the client's namespace holds
`client_id`, `client_secret` (confidential clients) and `issuer`. portus-idp
only ever sees the secret's SHA-256. Delete the Secret's `client_secret` key to
rotate it.

Redirect URIs (and post-logout redirect URIs) are matched exactly. `https` with a host; `http` only on
`127.0.0.1`, `[::1]` or `localhost`; public clients may also use a reverse-DNS
custom scheme (`com.example.app:/callback`).

`backchannelLogoutURI` is an absolute `https` URI without a fragment, with a
host name, not an IP address. `http` is allowed only to a Service in the
cluster (a host ending `.svc` or `.svc.cluster.local`), whose traffic stays
inside it. An `https` receiver needs a certificate from a publicly trusted
CA, unless you set the chart's `idp.backchannelLogout.caSecret`: a Secret in
the release namespace holding `ca.crt` (a cert-manager CA issuer's Secret
works as is), which portus-idp then trusts too. Without it, deliveries to a
receiver with a private-CA certificate fail, and show only in portus-idp's
log and `portus_idp_backchannel_logout_total{result="failed"}`.

An `https` host isn't checked by the address it resolves to, so a name that
resolves inside the cluster or to a private network is accepted, and
portus-idp POSTs to it from its own pod. Grant `create` and `update` on
OIDCClient only to people you trust to choose where portus-idp sends a POST.

`Accepted=False` reasons: `Invalid`, `IdentityProviderNotFound`, `NotAllowed`
(the IdentityProvider's `allowedClients` does not include this namespace),
`SecretConflict` (the Secret exists and another object owns it).

## MCP clients (Client ID Metadata Documents)

MCP clients (Claude, Claude Code, editors) do not register in advance. Their
client id is an https URL serving their metadata, for example
`https://claude.ai/oauth/mcp-oauth-client-metadata`. With
`clientIDMetadataDocuments` set, portus-idp accepts such a client id when its
host is in `allowedHosts` (an exact host, `*.domain`, or `*` for any public
host). Discovery then says `client_id_metadata_document_supported: true`.

- portus-idp fetches the document the first time the client shows up and
  caches it for an hour. The fetch is fenced:
  - only an allowed host;
  - only public addresses (no loopback, private, link-local or metadata
    ranges), with the connection pinned to the address that was checked;
  - no redirects, 5 s, 5 KiB.
- The document must name itself (`client_id` equal to the URL) and list
  `redirect_uris`. It must be a public client (`token_endpoint_auth_method`
  `none`), so PKCE (S256) is required.
- **Consent.** Such a client is a stranger, so the user is asked once on a
  page naming the client, its host (which its URL proves), the scopes, the
  `resource` and where it will return to. The answer is remembered for 30 days
  per user, client and scope; asking for more scopes, or `prompt=consent`,
  asks again. `prompt=none` without consent gets `consent_required`. The page
  cannot be framed (`frame-ancestors 'none'`), and only the browser session
  it was shown to can answer it, once. Registered `OIDCClient`s are
  first-party and never see it.

An MCP server behind an AIRoute trusts the issuer through
`auth.jwt.identityProviderRef`; its tokens are then verified with the keys
the controller already holds, with no fetch by the ledger:

```yaml
kind: AIRoute
spec:
  auth:
    jwt:
      identityProviderRef: {name: login, namespace: portus}
      audience: https://mcp.example.com/mcp      # the `resource` clients ask for
      scopes: [openid, mcp]
      toolsClaim: scope                          # or toolsByGroup, or tools: Any
```

On a route that reads the callable tools from the token's `scope`
(`toolsClaim: scope`), a refused `tools/call` answers 403 with
`WWW-Authenticate: Bearer error="insufficient_scope", scope="..."`. The scope
lists the route's scopes, the token's and the tool's, so the client can step
up by asking for them. Routes that grant tools by group keep the JSON-RPC
error.

## Refresh tokens

A client gets a refresh token when it asks for the `offline_access` scope.
Refresh tokens are opaque, stored as hashes, and rotate on every use; the
tokens issued from one authorization code form a family that ends after
`refreshTTL`. A refresh may narrow the scope, never widen it. The refreshed ID
token keeps `sub`, `aud`, `azp` and `auth_time`, and carries no `nonce`.

With `revalidateOnRefresh` (the default), every refresh first refreshes the
upstream login with the upstream's own refresh token, so a user disabled or
removed at Okta stops getting tokens at their next refresh, not when the family
expires. Claims and groups come back fresh and `allowedGroups` is checked
again. This fails closed:

| The upstream | Result |
|---|---|
| answers | new tokens with the upstream's current claims |
| refuses (`invalid_grant`, 4xx) | `invalid_grant`; the family is revoked |
| cannot be reached (network, 5xx, 429) | `503 temporarily_unavailable`; the refresh token is not used up, retry it |
| gave no refresh token at login | no refresh token is issued (the upstream needs `offline_access` in `scopes`, or the equivalent) |

Turn it off and refresh tokens live their `refreshTTL` regardless of the
upstream.

A refresh token presented a second time ends its whole family, including the
token the first presentation got: two presentations of one token cannot be
told apart from theft. That holds for two requests at the same moment too, so
a client must send one refresh at a time per family (one in flight, then use
the token it returns), even across its own tabs or workers.

## Revocation and logout

`/revoke` (RFC 7009) takes the client's credentials and a refresh token (its
whole family is revoked) or an access token (userinfo stops answering for it;
data planes verifying the JWT locally still accept it until it expires).
Unknown tokens and tokens of another client get the same `200`.
Revoking a refresh token also revokes, at the upstream's
`revocation_endpoint`, the upstream refresh token its family held
(`revalidateOnRefresh`, the default), so the upstream's grant ends too.
Families started from the same browser login share that upstream token
until one of them refreshes. This is best effort: the family is revoked here
whatever the upstream answers.

`/logout` ends the browser's session at the issuer. It sends the user back to
`post_logout_redirect_uri` (with `state`) only when an `id_token_hint` signed
by this issuer names the client and the URI is registered for it; otherwise
it shows a page. A hint that does not verify, or a return address without a
hint, gets an error page and no logout. Refresh-token families survive logout
(that is what `offline_access` asks for); revoke them at `/revoke`.

A logout at portus-idp's `/logout` also reaches every application that got
tokens in that browser session and set `backchannelLogoutURI` (OpenID Connect
Back-Channel Logout 1.0). Only that does: a session that expires, a token
revoked at `/revoke`, or a session ended at the upstream sends nothing. The
application must implement Back-Channel Logout 1.0 to act on the token; one
that doesn't keeps its own session until it expires. portus-idp POSTs each one a `logout_token` (form-encoded), a JWT
signed with the issuer's current key, `typ: logout+jwt`, carrying `iss`,
`aud` (the client id), `iat`, `exp` (2 minutes), `jti`, `sub`, `sid` and
`events: {"http://schemas.openid.net/event/backchannel-logout": {}}`, and
no `nonce`. `sid` is the session's id as the ID tokens from that session
carry it, so the application ends that session only. It is derived one way
from the browser's session cookie and does not reveal it. Which applications
to tell is kept in the store, so with several replicas the one handling the
logout tells the applications whose logins went through the others. A code
issued before the logout and exchanged after it is refused (`invalid_grant`),
so no application holds tokens from a session it was not told has ended.
A session started before back-channel logout existed works on as before.
An application that got its tokens from it before the upgrade is not on its
list, so a logout doesn't reach that application; one that signs in after
the upgrade is told.

Delivery never holds up the logout. Tokens go on a queue of 1024 and out from
portus-idp, 16 at a time and at most 2 at a time to one receiver (scheme,
host and port), with at most 64 queued for one receiver, so one that never
answers can't hold up or crowd out the rest. Each POST
is bounded at 5 s; redirects are not followed; logs name the receiver's
origin, never its full URI.
No answer, a timeout or a 5xx is retried 3 times (after 0.5, 1 and 2 s); any
other non-2xx answer is final. A full queue, or a receiver's full share of
it, drops the token. A token still
queued when the pod stops is lost, as Back-Channel Logout allows: the
application's own session then ends when it expires. Each outcome is counted
in `portus_idp_backchannel_logout_total`.

With `upstream.oidc.logout: {type: EndSession}`, logging out here also ends
the user's session at the upstream with OpenID RP-Initiated Logout: portus-idp
ends its own session and sends the browser to the upstream's
`end_session_endpoint` with the upstream's ID token from the login as
`id_token_hint`. The upstream sends it back to `<issuer>/logout/callback`,
which goes on to the application's `post_logout_redirect_uri` (with `state`)
or shows the page. Register `<issuer>/logout/callback` with the upstream as a
post-logout redirect URI. The upstream's ID token is kept with the session,
sealed with the provider's key. An upstream that advertises no
`end_session_endpoint`, a session from before the setting, or an upstream
that cannot be reached ends only the session here.

Upstream logout is optional in OpenID Connect, and some providers (WorkOS
Connect) do not offer it. For those, have the application send
`prompt=login` when the user signs in again: portus-idp passes it to the
upstream, which asks for credentials even while its own session lives.

## Agents and services

Three grants issue tokens without a browser.

| Grant | Who calls | Token |
|---|---|---|
| `client_credentials` | a Confidential OIDCClient (its secret) or an Agent | for the caller itself: `sub` is the client id or `agent:<namespace>/<name>` |
| `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693) | an Agent with delegation | acts for the user whose token it presents: `sub` is the user, `act.sub` the Agent |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` with an ID-JAG | a Confidential OIDCClient or an Agent with delegation | for the user the upstream's Identity Assertion JWT Authorization Grant names (an Agent's acts for the user) |

None of them issues a refresh or ID token, and `openid` and
`offline_access` are refused.

### Agent

An `Agent` is a logical agent: the pods running as one of its service accounts
are it, wherever they run in its namespace. Several workloads can be one
agent.

```yaml
apiVersion: portus-gateway.dev/v1beta1
kind: Agent
metadata:
  name: triage
  namespace: support
spec:
  identityProviderRef: {name: login, namespace: portus}
  workloads:
    - serviceAccount: triage-bot        # in this namespace
    - spiffeID: spiffe://example.org/ns/support/sa/triage   # a workload certificate; see below
  audiences:                            # what its tokens may be for
    - https://mcp.example.com/mcp
    - agent:support/escalation          # may hand a delegated token on to this Agent
  tools: ["github.read*", "jira.*"]     # a ceiling on the MCP tools its tokens grant; ["*"]: any, empty or absent: none
  delegation:
    enabled: true                       # needs the IdentityProvider's allowedDelegation
    groups: [support]                   # only for users in one of these groups
    maxScopes: [github.read, jira.write]
    maxDepth: 1                         # most nested act claims; default 1, at most 5
    subjectAudiences:                   # also exchange user tokens issued for these URLs (see below)
      - https://triage.example.com/mcp
  tokenTTL: 5m                          # default 5m, at most 1h
  disabled: false                       # the kill switch
```

Its status carries `agentID` (`agent:support/triage`), `Accepted` and
`Enabled`, and `WorkloadShared` when another Agent names one of its service
accounts: any pod running as that account can then log in as either Agent by
naming it, so give each Agent its own. An Agent its IdentityProvider does not allow (`allowedAgents`, or
`allowedDelegation` when delegation is on) is `Accepted=False NotAllowed`.

### Logging in as an Agent

The pod mounts a projected service-account token whose audience is the
issuer, and presents it as its client assertion. portus-idp asks the API
server who it belongs to (TokenReview, which also checks that the pod still
exists); a pod's default API token is for another audience and is refused.

```yaml
volumes:
  - name: portus-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: https://login.example.com
            expirationSeconds: 600
```

```sh
curl -s https://login.example.com/token \
  -d grant_type=client_credentials \
  -d resource=https://mcp.example.com/mcp \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  --data-urlencode client_assertion@/var/run/portus/token
```

`resource` must be one of the Agent's `audiences`; it may be left out when
there is only one. When a service account is named by several Agents, send
`client_id=agent:<namespace>/<name>` to pick one.

### Logging in with a workload certificate

Pods that already hold an X.509 certificate naming their SPIFFE id
(Kubernetes pod certificates from a signer you run, or SPIRE) can log in
with it and nothing else. The IdentityProvider names the CAs that issue
them:

```yaml
kind: IdentityProvider
spec:
  workloadCertificates:
    caCertificateRefs:
      - {kind: ClusterTrustBundle, name: workload-ca}
      - {kind: ConfigMap, name: workload-ca}   # key ca.crt, in the IdentityProvider's namespace
```

The Agent lists the SPIFFE ids that are it
(`spiffe://<trust domain>/ns/<the Agent's namespace>/...`, or under a granted
prefix; see below), and the pod asks
for a token over a connection that presents its certificate:

```sh
curl -s https://login.example.com/token --cert tls.crt --key tls.key \
  -d grant_type=client_credentials \
  -d client_id=agent:support/triage
```

portus-idp verifies the chain against those CAs itself and reads the SPIFFE
id from the verified certificate. The token is always bound to that
certificate (see below). The CA references are re-read every 10 minutes; one
that does not resolve sets `ResolvedRefs=False` and stops certificate logins
until it does, without affecting anything else. The Gateway listener must ask
for client certificates (see below).

An Agent may also list SPIFFE ids outside `/ns/`, such as certificates a
hub issues to remote sites, when the IdentityProvider grants its namespace a
prefix. Only the IdentityProvider can grant one, so an Agent's namespace
cannot claim another workload's ids on its own:

```yaml
kind: IdentityProvider
spec:
  workloadCertificates:
    caCertificateRefs:
      - {kind: ClusterTrustBundle, name: workload-ca}
    spiffeIDPrefixes:
      - namespace: agentkit
        prefix: spiffe://example.org/site/   # ends in /; never under /ns/
```

Agents in `agentkit` can then list `spiffe://example.org/site/<name>`. Any
CA in `caCertificateRefs` can issue a certificate for any id, so grant a
prefix only when those CAs are the ones that issue it. An Agent that lists an
id outside `/ns/<its namespace>/` without a matching grant is
`Accepted: False` with reason `NotAllowed`. These ids log in and bind
tokens the same way namespaced ids do.

Workload certificates usually carry no revocation list. To revoke a stolen
or leaked key, set `revokedBefore` on the workload. Its value is the time the
key was revoked, and the workload then gets a new certificate:

```yaml
  workloads:
    - spiffeID: spiffe://example.org/ns/support/sa/triage
      revokedBefore: "2026-12-12T20:31:00Z"
```

A certificate issued (`NotBefore`) before that time no longer logs in, and
the change takes effect as soon as the controller sees it.
Tokens the Agent got before it are refused at once: by data planes (as its
`sub` or anywhere in an `act` chain, including cached tokens) and by
portus-idp when exchanged on. A token names the Agent, not the workload, so
the cut-off ends the older tokens of all its workloads; they log in again.

### Acting for a user

A user's access token can be exchanged only by the Agent it was issued for:
the user's client asks for it with `resource=agent:<namespace>/<name>`, or
with a URL the Agent claims (below). The Agent trades it:

```sh
curl -s https://login.example.com/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$USER_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d resource=https://mcp.example.com/mcp \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  --data-urlencode client_assertion@/var/run/portus/token
```

**An Agent that is itself an MCP server.** MCP clients ask for their token
with `resource` set to the server's URL (RFC 8707), so the token an MCP
server receives names its URL, not `agent:<namespace>/<name>`. An Agent that
serves that URL lists it in `delegation.subjectAudiences`, and exchanges user
tokens issued for it as above. Entries are https URLs. Each URL belongs to
one Agent per IdentityProvider: the oldest claim wins, and a younger Agent
claiming it reports `SubjectAudiences: False`, reason `Conflicted`, naming
the holder. Only an Agent the IdentityProvider's `allowedDelegation` admits
claims any. The server must receive the user's token: put an HTTPRoute with a
JWTAuthPolicy in front of it. An AIRoute strips the client's `Authorization`
before the request reaches its provider, so a server behind one has no token
to exchange.

The result only narrows what the user's token allowed:

- `scope`: what was asked for, else all the user's scopes, never beyond the
  user's token nor `delegation.maxScopes`. An explicit ask beyond either is
  `invalid_scope`.
- `agent_tools`: the Agent's `tools`, intersected with those of every Agent
  earlier in the chain. Always present: `[]` means no tools.
- `exp`: the Agent's `tokenTTL`, never later than the user's token.
- the user must be in `delegation.groups` when it is set, and the user's token
  must not be revoked.

The result also carries the user's `email`, so data planes and the ledger
name the user by address (`on_behalf_of`).

**Handing a user over from an app.** Often the user logged in to an app,
not to the Agent: a chat front end that starts an agent for them, or a
scheduler that runs one later on their behalf. A Confidential `OIDCClient`
can exchange a user token issued to it for one whose audience is an Agent of
its own namespace, which the Agent then exchanges as above:

```yaml
kind: OIDCClient
spec:
  tokenExchange:
    agents: [triage]        # Agents in this namespace, or "*"
```

```sh
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" https://login.example.com/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$USER_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d resource=agent:support/triage
```

The app is not an actor: the chain reads user → Agent. It is named
instead: the token it gets, and every token the Agent (and any Agent after
it) exchanges it for, carries `handoff_by: <the app's client id>`. The Agent must allow
delegation, the subject must be the user's own token issued to this client
(not one already meant for an Agent), and the result lives no longer than
the Agent's `tokenTTL` (default 5m) or the user token, whichever ends first. With
no user present, the app keeps the user's refresh token (`offline_access`),
refreshes, and hands the fresh access token over. A user access token lives
`tokens.accessTTL` (default 1h) and an Agent's token at most its `tokenTTL`
(default 5m) and never past the user's, so work that runs longer exchanges
again.

A delegated token whose audience is another Agent (one of the first Agent's
`audiences`) can be exchanged again by that Agent: its `act` nests the
first (`{"sub": "agent:support/escalation", "act": {"sub": "agent:support/triage"}}`).
Each Agent's `maxDepth` bounds the nesting; an Agent cannot appear twice in a
chain, and every Agent in it must still be enabled.

### ID-JAG

With an Identity Assertion JWT Authorization Grant from the upstream (draft
`oauth-identity-assertion-authz-grant`: `typ: oauth-id-jag+jwt`, `aud` this
issuer, `client_id` the caller's id), a client gets a token for the user
without a browser:

```sh
-d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer -d assertion="$ID_JAG"
```

The assertion is verified with the upstream's keys and used once. Its `scope`
is a ceiling, its `resource` the default audience. An Agent's token acts for
the user, under the same delegation rules as an exchange.

### Certificate-bound tokens

A token in a log, a crash dump or a compromised MCP server is as good as the
credential that minted it, until it expires. An Agent that connects with a
TLS client certificate gets tokens tied to it (RFC 8705): the token carries
`cnf.x5t#S256`, the SHA-256 of that certificate, and a data plane accepts it
only over a connection that presents the same certificate. Without the
certificate's private key, a stolen token is useless. `certificateBound:
true` makes it the only way: the Agent gets no token without a certificate.

```yaml
spec:
  certificateBound: true
```

The agent needs a client certificate and must present it to the gateway
both when it asks for a token and when it uses one. Kubernetes pod
certificates (`PodCertificateRequest`, an X.509 certificate per pod from a
signer you run) are one source; any certificate the listener trusts works.
The Gateway listeners in front of the IdentityProvider and the resources
must ask for client certificates. `AllowInsecureFallback` keeps them
optional, so browsers and other clients carry on as before:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
spec:
  tls:
    frontend:
      default:
        validation:
          mode: AllowInsecureFallback
          caCertificateRefs:
            - {kind: ConfigMap, name: workload-ca}   # ca.crt: the signer's CA
```

- portus-idp refuses a `certificateBound` Agent (`invalid_client`) when the
  connection presented no certificate. An exchanged or ID-JAG token is bound
  to the acting Agent's certificate.
- The data plane reports the certificate chain to portus-idp in
  `x-portus-client-cert` (each certificate's DER in base64, comma-separated,
  leaf first). It sets that header on every request it forwards, from the
  connection only, and removes any value a client sent. A pod that reaches
  portus-idp's Service directly can write the header itself, which gains it
  nothing: certificates are public, but a token is bound to the certificate
  named and is usable only by whoever holds its private key, and a
  certificate login is checked against the workload CAs by portus-idp
  itself. A NetworkPolicy that admits only the data planes to portus-idp
  closes the path anyway.
- A token with a `cnf` the data plane cannot check (DPoP's `jkt`, say) is
  refused rather than treated as a bearer token.
- Discovery advertises `tls_client_certificate_bound_access_tokens: true`.
- The Agent's `ClientCertificates` condition says whether a Gateway listener
  serving its issuer asks for client certificates: `False` (`NotRequested`)
  names the Gateway and port without `spec.tls.frontend` validation. Two
  limits: it is re-checked every 10 minutes, so it can lag a Gateway TLS
  change by that long; and it checks only Gateway parents of the issuer's
  route, not ListenerSet parents, so an issuer served only through a ListenerSet
  reports `IssuerNotBound`.

### On the data planes

- A delegated token charges the Agent and names the user: on an AIRoute the
  ledger row's key is the Agent and its `on_behalf_of` is the user, as with
  `auth.onBehalfOf`.
- `agent_tools` caps the tools a `tools/call` may name, whatever the token's
  scopes or groups grant. An Agent's token (with `act`, or whose `sub` is an
  Agent) without the claim, or with `[]`, may call no tool; the refusal names
  `spec.tools`.
- A disabled Agent, or one its IdentityProvider no longer allows, is refused
  at once: the controller sends the data planes its id, and a token whose
  `sub` or any `act` is that Agent is rejected, cached or not. Deleting an
  Agent stops new tokens; the ones it holds run out within `tokenTTL`.
- A certificate-bound token (`cnf.x5t#S256`, from any issuer) is accepted
  only over a TLS connection presenting that certificate: on AIRoutes,
  JWTAuthPolicy routes and listener JWT filters.
- portus-idp logs every token it issues without a browser with the
  workload's service account and pod, the `act` chain and its depth, and the
  certificate thumbprint a bound token names.

## Protecting a route with the issuer's tokens

```yaml
apiVersion: portus-gateway.dev/v1beta1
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

In the IdentityProvider's own namespace the keys come from the
IdentityProvider, not from a fetch of `/keys`. In any other namespace (as
here) the controller fetches them from the issuer like any other issuer's
(OpenID discovery, or `jwksUri`), into a key set of that namespace's own, so
the controller must reach the issuer's URL. An IdentityProvider never changes
the keys another namespace's routes trust. AIRoutes that name the
IdentityProvider with `auth.jwt.identityProviderRef` get its keys directly,
wherever they live: IdentityProviders live in the release namespace to be
referenced, so the ref needs no ReferenceGrant. The route's owner opts in by
naming it, and tokens still need the route's audience.

Two IdentityProviders naming one issuer: the oldest serves it; the other is
`Accepted: False` with reason `Conflicted`, and its `idp-<name>` HTTPRoute is
deleted. When the one serving the issuer is deleted or names another issuer,
the other is re-run at once and takes the issuer over.

## Security

- Errors before the client and redirect URI are known are shown on a page,
  never redirected. Every authorization response carries `iss` (RFC 9207).
- A login is bound to the browser that started it (a cookie checked on the
  callback), and its state is used once.
- An authorization code is used once; a second use is refused and revokes the
  tokens the first produced, refresh family included.
- A refresh token is used once; presenting a rotated-away one revokes its
  whole family (the thief's copy and the owner's alike). Refreshes of one
  family run one at a time, so the upstream never sees its refresh token twice.
- A PKCE verifier sent for a code issued without a challenge is refused.
- Session cookies are `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Lax`.
- Session ids, codes and refresh tokens are stored as SHA-256 hashes. The
  upstream's refresh tokens, which must be sent back to it, are stored
  encrypted (AES-256-GCM, bound to the issuer).

## Storage

One replica keeps sessions, codes and issued tokens in SQLite on a volume. If
its pod is lost, nobody can log in or refresh until the volume is attached
somewhere else. To survive losing a pod or its node, run two or more replicas
sharing Postgres:

```yaml
idp:
  enabled: true
  replicas: 2
  storage:
    postgres:
      url: postgres://portus@postgres.db:5432/portus   # no password here
      passwordSecret:
        name: idp-postgres    # in the release namespace
        key: password
      tls:
        caSecret:
          name: postgres-ca   # the CA that signed the server's certificate
          key: ca.crt
```

- `helm install` refuses `idp.replicas` above 1 without
  `idp.storage.postgres.url`, a `url` without `passwordSecret.name`, and a
  `url` without exactly one of `tls.caSecret.name` and `tls.plaintext: true`.
- The database must exist and the user must be able to create tables in it:
  `portus-idp` creates its tables on start. A URL that carries a password is
  refused; the password comes only from the Secret.
- TLS is required and the server's certificate is verified, chain and host
  name, against `tls.caSecret` only (a Secret, because cert-manager and
  Postgres operators such as CloudNativePG publish their CA as `ca.crt` in
  one). A server without TLS, or with a certificate that does not verify, is
  refused and the replica does not start; the log says why. `tls.plaintext:
  true` turns TLS off, for a test database on a network you trust.
- With two or more replicas, the pods prefer different nodes
  (`podAntiAffinity` on `kubernetes.io/hostname`, preferred, so a one-node
  cluster still runs them all).
- With two or more replicas the chart adds a PodDisruptionBudget
  (`minAvailable: 1`) and drops the volume.
- Any replica can finish a login, consent or refresh another one started:
  everything a request leaves behind is in the database. Codes, refresh
  tokens and pending logins stay single-use across replicas, and refreshes of
  one family take turns across replicas (a Postgres advisory lock), so the
  upstream never sees its refresh token twice.
- A deleted pod goes on serving for 5 s while the Service stops sending it
  requests, then finishes the requests in flight.
- A request waits at most 5 s for a connection, a statement runs at most
  10 s, and a refresh waits at most 30 s for another replica's refresh of the
  same family. A token request that runs out of any of these, or finds
  Postgres unreachable, gets `503 temporarily_unavailable` with
  `Retry-After: 1`. A refresh that could not get its connection or lock has
  used nothing up, so retrying the same request works. A request that fails
  after it used its code or refresh token gets `invalid_grant` on retry, as
  any second use does, and the user logs in again. `/readyz` reports not ready while Postgres cannot be reached.

Capacity per replica:

| | Per replica |
|---|---|
| Refreshes in flight at once | 8 (each holds a lock connection across its upstream call; the 9th waits up to 5 s, then gets the 503) |
| Postgres connections | up to 24: 16 for statements, 8 for refresh locks |

A replica's refresh rate is therefore about 8 divided by the upstream's
refresh latency (8/s at 1 s, 16/s at 0.5 s); add replicas for more. Size
Postgres for `max_connections >= 24 × N + R`. N is the most portus-idp pods
alive at once: during a rollout, the new pods (up to 25 % more, rounded up)
start while old ones still finish their requests, so take N as twice
`idp.replicas` to be safe. R is what Postgres's other clients and its
`superuser_reserved_connections` (3 by default) need. Two replicas:
`24 × 4 + 3 = 99`, just under Postgres's default of 100; raise
`max_connections` for three or more.

Moving from SQLite to Postgres copies nothing: users log in again, and refresh
tokens issued before stop working.

`portus-idp` reads the CA file at start only. After rotating the CA in
`tls.caSecret`, restart it (`kubectl rollout restart deployment -n <release
namespace> -l app.kubernetes.io/component=idp`); until then its new
connections fail and `/readyz` reports not ready.

## Operating

`portus-idp` serves `/healthz`, `/readyz` (ready once it has read its
configuration, and only while its store answers) and `/metrics` on port 8081:

| Metric | |
|---|---|
| `portus_idp_logins_total{result}` | Upstream logins: `ok`, `failed`, `upstream_denied`, `unbound` (callback in another browser) |
| `portus_idp_tokens_issued_total` | Token responses |
| `portus_idp_code_replays_total` | Codes presented twice: worth an alert |
| `portus_idp_denials_total{error}` | Refused requests by OAuth error |
| `portus_idp_refreshes_total{result}` | Refreshes: `ok`, `reused` (a rotated-away token came back: worth an alert), `upstream_refused`, `upstream_unavailable`, `denied` (groups) |
| `portus_idp_revocations_total{kind}` | Tokens revoked at `/revoke`: `access_token`, `refresh_token` |
| `portus_idp_logouts_total{result}` | Logouts: `ok`, `redirected`, `refused` |
| `portus_idp_backchannel_logout_total{result}` | Logout tokens sent to applications: `ok`, `failed` (refused, or no answer after the retries), `dropped` (the queue, or the receiver's 64 places in it, was full) |
| `portus_idp_consents_total{decision}` | Consent page answers: `allowed`, `denied` |
| `portus_idp_agent_tokens_total{grant}` | Tokens without a browser: `client_credentials`, `token_exchange`, `id_jag` |

Each login, refresh and logout is logged with its `sub` and client; a revoked
family is logged with the reason.

It reads one Secret, `portus-idp-config`, which the controller writes; its Role
allows nothing else. A ClusterRole lets it create TokenReviews, to check an
Agent's service-account token.
