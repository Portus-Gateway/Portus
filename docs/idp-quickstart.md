# Quickstart: two apps behind one login

This page puts two apps behind single sign-on with Portus on a local k3d
cluster. You log in to Grafana once, then open a second app, whoami, and you
are already signed in. It takes about 10 minutes with the bundled mock
upstream, and about 30 with your own (Okta, Entra ID, Google, Keycloak).

The terms on this page:

- **Gateway**: a Kubernetes Gateway API object that says which ports and host
  names Portus serves. Each port and host name is a **listener**.
- **Upstream**: the OpenID provider that holds your users and checks their
  passwords, such as Okta. Portus never sees a password.
- **IdentityProvider**: a Portus object that turns a URL on your Gateway into
  an OpenID Connect **issuer**, the address apps log in with. It hands each
  login to one upstream.
- **OIDCClient**: a Portus object that registers one app with an
  IdentityProvider. Portus writes the app's client id and secret into a
  Kubernetes Secret next to it.

Grafana speaks OpenID Connect itself. whoami knows nothing about logins, so
oauth2-proxy logs the user in and passes who they are to it in headers.
Between them they cover both kinds of app you bring.

`deploy/examples/idp-sso/check.sh` runs this page's commands on a new cluster
and logs in to both apps, so the page stays true.

## Before you start

You need docker, [k3d](https://k3d.io) 5, kubectl, Helm 3.8 or later and
openssl, and ports 80 and 443 free on your machine. Clone the repository and
run every command from the examples folder:

```sh
git clone https://github.com/Portus-Gateway/Portus.git && cd Portus/deploy/examples/idp-sso
```

The apps live at `https://login.sso.localhost`, `https://grafana.sso.localhost`
and `https://whoami.sso.localhost`. Chrome, Firefox, Edge and curl send every
`*.localhost` name to your own machine. For another browser, add this line to
`/etc/hosts`:

```text
127.0.0.1 login.sso.localhost grafana.sso.localhost whoami.sso.localhost mock.sso.localhost
```

## 1. Create a cluster

Create a k3d cluster that forwards ports 80 and 443 to it, then install the
Gateway API objects:

```sh
k3d cluster create portus-quickstart --image rancher/k3s:v1.36.4-k3s1 \
  -p "80:80@loadbalancer" -p "443:443@loadbalancer" \
  --k3s-arg "--disable=traefik@server:0" --wait --timeout 180s
kubectl apply --server-side --request-timeout=60s -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
```

You should see:

```text
INFO[0015] Cluster 'portus-quickstart' created successfully!
...
customresourcedefinition.apiextensions.k8s.io/xtelemetrypolicies.gateway.networking.x-k8s.io serverside-applied
```

If you see `port is already allocated` or `address already in use` instead,
something else on your machine holds port 80 or 443. Stop it, run
`k3d cluster delete portus-quickstart`, and create the cluster again.

## 2. Install Portus with the identity provider

Every host on this page, the mock upstream included, is served over HTTPS
with a certificate for `*.sso.localhost`. Make a small CA and that
certificate, signed by it:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=sso.localhost CA" -keyout ca.key -out ca.crt
openssl req -newkey rsa:2048 -nodes -subj "/CN=sso.localhost" -keyout sso.key -out sso.csr
printf 'subjectAltName=DNS:*.sso.localhost\n' > sso.ext
openssl x509 -req -in sso.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile sso.ext -out sso.crt
```

`openssl` prints a line of `.+++` progress dots for each key, and a
`Certificate request self-signature ok` line.

`idp.enabled` adds portus-idp, the service that serves every IdentityProvider.
portus-idp calls upstreams only over HTTPS (plain HTTP only to a Service in
the cluster), so give it the CA as well (`idp.upstream.caSecret`):

```sh
kubectl create namespace portus
kubectl create secret generic sso-ca -n portus --from-file=ca.crt=ca.crt
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.11.1 \
  --namespace portus --set idp.enabled=true --set idp.upstream.caSecret=sso-ca --wait
kubectl get pods -n portus
```

You should see the release deployed, and the controller and portus-idp
running:

```text
STATUS: deployed
...
NAME                                                READY   STATUS    RESTARTS   AGE
portus-portus-gateway-controller-5fb995876f-gn9h6   1/1     Running   0          18s
portus-portus-gateway-idp-6c88d4779f-56jrj          1/1     Running   0          18s
```

If you see a pod that is not `Running` instead, run `kubectl describe pod -n
portus <name>`: its Events at the bottom say why. `ImagePullBackOff` means
the image could not be pulled; check your connection and wait, since a slow
pull resolves itself.

## 3. Make the Gateway

`gateway.yaml` creates the namespace `sso` and a Gateway with one listener:
HTTPS on port 443 for `*.sso.localhost` (the issuer, the mock upstream and the
apps). It accepts routes only from the namespaces that need it
(`allowedRoutes`): `portus`, where the issuer's and the mock's routes live,
and `sso`, where the apps' routes live. It also
adds the Service `sso-gateway`, a fixed name inside the cluster for the
Gateway's pods, which it selects by the labels Portus puts on every Gateway's
pods.

```sh
kubectl apply -f gateway.yaml
```

```text
namespace/sso created
gateway.gateway.networking.k8s.io/sso created
service/sso-gateway created
```

Store the certificate from step 2 as the listener's Secret, and give the apps
the CA so they trust it when they call the issuer:

```sh
kubectl create secret tls sso-tls -n sso --cert sso.crt --key sso.key
kubectl create configmap sso-ca -n sso --from-file=ca.crt=ca.crt
```

```text
secret/sso-tls created
configmap/sso-ca created
```

A certificate from your own throwaway CA is fine for trying Portus out. Your browser warns
about it on each host the first time ("Your connection is not private" in
Chrome, "Warning: Potential Security Risk Ahead" in Firefox); choose
**Advanced**, then **Proceed** or **Accept the Risk and Continue**. On a real
cluster, use a certificate from your usual CA or cert-manager instead.

Your machine sends `*.sso.localhost` to the cluster through k3d's ports. Apps
inside the cluster need the same: Grafana and oauth2-proxy call the issuer,
and portus-idp calls the mock upstream. `cluster-dns.yaml` tells the cluster's
DNS to answer every `*.sso.localhost` name with the Service `sso-gateway`:

```sh
kubectl apply -f cluster-dns.yaml
kubectl rollout restart deployment coredns -n kube-system
kubectl rollout status deployment coredns -n kube-system --timeout=120s
kubectl wait gateway sso -n sso --for=condition=Programmed --timeout=180s
kubectl wait pods -n sso -l gateway.portus.dev/name=sso --for=condition=Ready --timeout=180s
```

```text
configmap/coredns-custom created
deployment.apps/coredns restarted
deployment "coredns" successfully rolled out
gateway.gateway.networking.k8s.io/sso condition met
pod/sso-...  condition met
```

`Programmed` means Portus has configured the Gateway; the second wait is for
the Gateway's own pods to start serving.

If the wait times out instead, run `kubectl describe gateway sso -n sso`: the
listener conditions name the problem, often a missing `sso-tls` Secret. If
`kubectl get pods -n sso` shows a pod that is not `Running`, `kubectl describe`
it as in step 2.

On a cluster with real DNS names for the issuer and the apps, skip
`cluster-dns.yaml`.

The Gateway now answers, though nothing is routed to it yet:

```sh
curl -sk --max-time 10 https://login.sso.localhost/ -o /dev/null -w '%{http_code}\n'
```

```text
404
```

If you see `000` instead, the Gateway's address is not answering yet: wait a
few seconds and run it again. If it stays `000`, your machine may not send
`*.localhost` names to itself: try `curl -sk --max-time 10 --resolve
login.sso.localhost:443:127.0.0.1 https://login.sso.localhost/`, and if that
answers, add the `/etc/hosts` line from [Before you start](#before-you-start).

## 4. Connect the upstream

Pick one option.

### Option A: the mock upstream (10 minutes)

The mock upstream signs everyone in as `alice`, in the group `staff`, without
asking for a password. Portus serves it at `https://mock.sso.localhost/default`.
`mock-upstream/` also holds the Secret `upstream-client` with a dummy client
secret, which the mock accepts.

```sh
kubectl apply -f mock-upstream/
kubectl rollout status deployment mock-upstream -n portus --timeout=120s
```

```text
deployment.apps/mock-upstream created
service/mock-upstream created
httproute.gateway.networking.k8s.io/mock-upstream created
secret/upstream-client created
deployment "mock-upstream" successfully rolled out
```

If the rollout times out instead, the image is still downloading or failed to:
`kubectl describe pod -n portus -l app=mock-upstream` says which. Run the
rollout command again once the image is pulled.

### Option B: your own upstream (30 minutes)

Register Portus as an application at your provider:

| Provider | Where | Notes |
|---|---|---|
| Okta | Applications › Create App Integration › OIDC, Web Application | Add the `groups` claim to the ID token (Sign On › OpenID Connect ID Token › Groups claim filter) |
| Entra ID | App registrations › New registration, platform Web | Add a client secret under Certificates & secrets, and the groups claim under Token configuration |
| Google | APIs & Services › Credentials › OAuth client ID, Web application | Google accepts only public domains as redirect URIs, so use a real domain for the issuer, not `sso.localhost`. Google sends no groups |
| Keycloak | Clients › Create client, Client authentication on | Add a Group Membership mapper with the claim name `groups` |

Each time, the redirect URI is `https://login.sso.localhost/callback` (the
issuer followed by `/callback`). Your provider gives you an issuer URL, a
client id and a client secret.

Put the client secret in the Secret `upstream-client`. `read -rs` keeps it off
your screen, your shell history and the command line:

```bash
read -rs UPSTREAM_SECRET   # paste the client secret, then press Enter
printf %s "$UPSTREAM_SECRET" | kubectl create secret generic upstream-client -n portus --from-file=client-secret=/dev/stdin
unset UPSTREAM_SECRET
```

```text
secret/upstream-client created
```

Then open `identityprovider.yaml` and change two lines to your provider's
issuer URL and client id. The issuer must be `https` (plain `http` only to a
Service in the cluster); if its certificate is not from a public CA, set
`idp.upstream.caSecret` as in step 2:

```yaml
      issuer: https://example.okta.com   # your provider's issuer, without a trailing slash
      clientID: 0oa1example              # the client id it gave you
```

If your provider's groups claim is not called `groups`, change
`claims.groups.from` too.

## 5. Create the IdentityProvider

`identityprovider.yaml` makes `https://login.sso.localhost` an issuer served
on the Gateway's HTTPS listener. `allowedClients` lets apps in namespaces
labelled `sso.localhost/clients: "true"` register with it, which `sso` is.

```sh
kubectl apply -f identityprovider.yaml
kubectl wait identityprovider login -n portus --for=condition=Programmed --timeout=120s
kubectl get identityprovider -n portus
kubectl get identityprovider login -n portus -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}{"\n"}{end}'
```

```text
identityprovider.portus-gateway.dev/login created
identityprovider.portus-gateway.dev/login condition met
NAME    ISSUER                        ACCEPTED
login   https://login.sso.localhost   True
Accepted=True Accepted
ResolvedRefs=True ResolvedRefs
Programmed=True Programmed
```

If the wait times out instead, the last command shows which condition is
`False` and why; the table in [When something's wrong](#when-somethings-wrong)
has the fix.

`Accepted` means the spec is valid, `ResolvedRefs` that the upstream's client
Secret was found, and `Programmed` that the issuer is routed to portus-idp.
The controller does not call the upstream here: a wrong upstream issuer or
client id shows only when you log in (see [When something's
wrong](#when-somethings-wrong)).

The issuer now serves its discovery document:

```sh
for i in $(seq 15); do curl -skf --max-time 10 https://login.sso.localhost/.well-known/openid-configuration && break; sleep 2; done
```

```text
{"authorization_endpoint":"https://login.sso.localhost/authorize", ... ,"issuer":"https://login.sso.localhost", ...}
```

The loop tries for up to 30 s, because the issuer's route takes a few seconds
to reach the Gateway. If it prints nothing, see the IdentityProvider's
conditions above and [When something's wrong](#when-somethings-wrong).

## 6. Register Grafana

`grafana.yaml` holds an OIDCClient named `grafana`, Grafana itself, and an
HTTPRoute for `grafana.sso.localhost`. Grafana's own login form is off, so
the only way in is through Portus; its built-in `admin` user gets a random
password from the Secret `grafana-admin`. The OIDCClient lists the one
address the issuer may send users back to:

```yaml
kind: OIDCClient
spec:
  identityProviderRef: {name: login, namespace: portus}
  type: Confidential
  redirectURIs:
    - https://grafana.sso.localhost/login/generic_oauth
```

```sh
openssl rand -hex 16 | tr -d '\n' | kubectl create secret generic grafana-admin -n sso --from-file=password=/dev/stdin
kubectl apply -f grafana.yaml
kubectl wait oidcclient grafana -n sso --for=condition=Accepted --timeout=60s
kubectl get oidcclient -n sso
kubectl describe secret grafana-oidc -n sso
kubectl rollout status deployment grafana -n sso --timeout=300s
```

```text
secret/grafana-admin created
oidcclient.portus-gateway.dev/grafana created
deployment.apps/grafana created
service/grafana created
httproute.gateway.networking.k8s.io/grafana created
oidcclient.portus-gateway.dev/grafana condition met
NAME      CLIENT ID     ACCEPTED
grafana   sso.grafana   True
...
Data
====
client_id:      11 bytes
client_secret:  43 bytes
issuer:         27 bytes
deployment "grafana" successfully rolled out
```

If the rollout times out instead, Grafana's image (about 200 MB) may still be
downloading: `kubectl describe pod -n sso -l app=grafana` says so; run the
rollout command again. A pod stuck in `CreateContainerConfigError` is waiting
for the Secret `grafana-oidc`, which appears once the OIDCClient is accepted.

The controller wrote the Secret `grafana-oidc` with the client id
(`<namespace>.<name>`), a generated client secret and the issuer. Grafana
reads its `[auth.generic_oauth]` settings from environment variables, two of
them from that Secret:

```yaml
- name: GF_AUTH_GENERIC_OAUTH_CLIENT_ID
  valueFrom: {secretKeyRef: {name: grafana-oidc, key: client_id}}
- name: GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET
  valueFrom: {secretKeyRef: {name: grafana-oidc, key: client_secret}}
- {name: GF_AUTH_GENERIC_OAUTH_SCOPES, value: openid email profile groups}
- {name: GF_AUTH_GENERIC_OAUTH_AUTH_URL, value: https://login.sso.localhost/authorize}
- {name: GF_AUTH_GENERIC_OAUTH_TOKEN_URL, value: https://login.sso.localhost/token}
- {name: GF_AUTH_GENERIC_OAUTH_API_URL, value: https://login.sso.localhost/userinfo}
- {name: GF_AUTH_GENERIC_OAUTH_USE_PKCE, value: "true"}
- {name: GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH, value: "contains(groups[*], 'staff') && 'Editor' || 'Viewer'"}
- {name: GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA, value: /etc/sso-ca/ca.crt}
```

The `groups` scope puts the user's groups in the tokens, and the role rule
makes members of `staff` Grafana Editors. `TLS_CLIENT_CA` is the certificate
from step 3, so Grafana trusts the issuer.

## 7. Register whoami behind oauth2-proxy

`whoami.yaml` holds an OIDCClient named `whoami`, a pod running whoami with
oauth2-proxy in front of it, and an HTTPRoute that sends
`whoami.sso.localhost` to oauth2-proxy. oauth2-proxy reaches whoami inside
the pod, so nothing reaches whoami without logging in. oauth2-proxy
reads the issuer, client id and client secret from the Secret `whoami-oidc`,
the same pattern as Grafana. It also needs a secret of its own to encrypt its
cookie; make a random one.

oauth2-proxy lets in anyone the issuer lets through (`--email-domain=*`). The
issuer decides who that is: the OIDCClient lists `allowedGroups: [staff]`, so
only users in the group `staff` can log in to whoami. Grafana's OIDCClient
lists none, so any user of the upstream can log in to Grafana.

```sh
openssl rand -hex 16 | tr -d '\n' | kubectl create secret generic oauth2-proxy -n sso --from-file=cookie-secret=/dev/stdin
kubectl apply -f whoami.yaml
kubectl wait oidcclient whoami -n sso --for=condition=Accepted --timeout=60s
kubectl rollout status deployment whoami -n sso --timeout=300s
```

```text
secret/oauth2-proxy created
oidcclient.portus-gateway.dev/whoami created
deployment.apps/whoami created
service/whoami created
httproute.gateway.networking.k8s.io/whoami created
oidcclient.portus-gateway.dev/whoami condition met
deployment "whoami" successfully rolled out
```

If the rollout times out instead, `kubectl describe pod -n sso -l app=whoami`
says why, as in step 6. If the oauth2-proxy container restarts, its log names
what it could not do: `kubectl logs -n sso deployment/whoami -c oauth2-proxy`.

## 8. Log in once, use both apps

1. Open <https://grafana.sso.localhost> and choose **Sign in with Portus**
   (the button's address is <https://grafana.sso.localhost/login/generic_oauth>,
   if you script the login).
   The browser goes to the issuer, then to the upstream. The mock signs you
   in at once; your own provider asks for your password. You land on
   Grafana's home page as `alice`, an Editor.
2. Open <https://whoami.sso.localhost>. You are signed in straight away: the
   issuer already knows you, so the upstream is not asked again. whoami
   prints the request it got, with who you are in the headers oauth2-proxy
   added:

```text
X-Forwarded-Email: alice@example.com
X-Forwarded-Groups: staff
X-Forwarded-Preferred-Username: alice
X-Forwarded-User: alice
```

That is single sign-on: one upstream login, two apps.

If the browser says the site can't be reached instead, it doesn't send
`*.localhost` names to your machine: add the `/etc/hosts` line from [Before
you start](#before-you-start). If it shows a certificate warning, accept it
as described in step 3. If an app shows an error after the login, find it in
[When something's wrong](#when-somethings-wrong).

## What to do next

- **Protect your own route.** An app with no login of its own can trust the
  issuer's access tokens directly. A JWTAuthPolicy on its HTTPRoute refuses
  requests without a valid token from the issuer, and passes claims on as
  headers:

  ```yaml
  apiVersion: portus-gateway.dev/v1beta1
  kind: JWTAuthPolicy
  metadata:
    name: my-api
    namespace: sso
  spec:
    targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: my-api}
    jwt:
      providers:
        - issuer: https://login.sso.localhost
          audiences: [sso.my-api]   # the client id the tokens are issued to
          claimToHeaders:
            - {claim: sub, header: X-User}
  ```

  A token must carry one of `audiences` in its `aud`. See [Protecting a route
  with the issuer's tokens](identity-provider.md#protecting-a-route-with-the-issuers-tokens).
- **Survive losing a pod.** This page runs one portus-idp replica on SQLite.
  For two or more replicas sharing Postgres, set `idp.replicas` and
  `idp.storage.postgres`: see [Storage](identity-provider.md#storage).
- **Log out.** `https://login.sso.localhost/logout` ends your session at
  portus-idp, and can end it at the upstream too. Grafana and oauth2-proxy
  keep their own sessions until those expire: logging out at the issuer does
  not sign you out of them. See [Revocation and
  logout](identity-provider.md#revocation-and-logout).

## Before you use this for real

This page cuts corners that a real deployment must not:

- **A real certificate** from your CA or cert-manager, instead of the
  self-signed one, and real DNS names instead of `cluster-dns.yaml`.
- **Narrow `allowedRoutes`** on every listener to the namespaces that need it,
  as `gateway.yaml` does, so no other namespace can take over a host name.
- **`allowedGroups`** on every OIDCClient, as `whoami.yaml` does, unless every
  user of your upstream should reach the app.
- **Postgres for more than one portus-idp replica**, so losing a pod doesn't
  stop logins: see [Storage](identity-provider.md#storage).

## When something's wrong

| What you see | Why | Fix |
|---|---|---|
| OIDCClient `Accepted=False`, reason `IdentityProviderNotFound`; the message lists the IdentityProviders that exist | `identityProviderRef` names something that is not an IdentityProvider, often the Deployment `portus-idp` | Name the IdentityProvider object: `kubectl get identityproviders -A` |
| OIDCClient `Accepted=False`, reason `NotAllowed` | The IdentityProvider's `allowedClients` does not include the app's namespace | Label the namespace (`kubectl label namespace <ns> sso.localhost/clients=true`) or widen `allowedClients` |
| IdentityProvider `ResolvedRefs=False`, `Secret upstream-client not found` | The upstream's client secret is missing, or in another namespace | Create `upstream-client` in the `portus` namespace (step 4) |
| IdentityProvider `Accepted=False`, reason `WrongNamespace` | IdentityProviders live in Portus's namespace | Create it in `portus` |
| The issuer's page says "The redirect_uri is not registered for this client" | The app sent a redirect URI that is not in its OIDCClient's `redirectURIs`, which must match exactly: scheme, host, port, path and trailing slash | Copy the `redirect_uri` from the browser's address bar into `redirectURIs` |
| The app says the issuer does not match (oauth2-proxy: `issuer did not match`) | The app's issuer URL ends in `/` and the issuer does not, or the other way round | Use the issuer exactly as `kubectl get identityprovider -n portus` shows it; the Secret's `issuer` key has it |
| The app cannot reach the issuer: `x509: certificate signed by unknown authority`, or a timeout | The app does not trust the Gateway's certificate, or cannot resolve the issuer's host inside the cluster | Mount the certificate (`sso-ca`) as in `grafana.yaml`, and apply `cluster-dns.yaml` (step 3) |
| Every condition is `True`, but the first login fails: the app says `temporarily_unavailable`, "the upstream identity provider cannot be reached" | The controller does not contact the upstream, so a wrong or unreachable `upstream.oidc.issuer` shows only now, when portus-idp fetches its discovery document | Check `curl <upstream issuer>/.well-known/openid-configuration`; its `issuer` must equal `upstream.oidc.issuer` |
| The upstream refuses the login (`invalid_client`, `redirect_uri_mismatch`) | The upstream does not know `https://login.sso.localhost/callback`, or the client id or secret is wrong | Register the redirect URI at the upstream; recreate `upstream-client` |
| The app gets `access_denied`, "you are not in a group allowed to use this application" | The OIDCClient's `allowedGroups` does not include any of the user's groups | Check the upstream sends groups, and `claims.groups.from` names its claim |

portus-idp logs the reason for each refused login:
`kubectl logs -n portus deployment/portus-portus-gateway-idp`.

## Clean up

```sh
k3d cluster delete portus-quickstart
rm -f sso.key sso.crt
```
