# Portus Deployment and Operations Guide

Portus is a Kubernetes Gateway API implementation in Rust. It deploys as a controller (a Kubernetes operator) that watches Gateway API resources, compiles routing config and streams it over mTLS gRPC to the dataplanes (proxies on the Rama network stack) it provisions: one Deployment, Service and PodDisruptionBudget per Gateway.

## Prerequisites

- Kubernetes 1.32+ (the Gateway API CRDs use CEL `format` helpers older API servers lack)
- Helm 3.8+ (OCI registry support)
- `kubectl` with cluster-admin access (the controller needs a ClusterRole for Gateway API resources, Secrets, Services, Deployments and EndpointSlices)

## Installing

### Gateway API CRDs

Portus uses the experimental channel of the Gateway API CRDs because it depends on GRPCRoute, TLSRoute, TCPRoute, UDPRoute and ListenerSet, which are not in the standard channel:

```bash
kubectl apply --server-side --force-conflicts \
  -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
```

### Helm chart

The chart is published to GHCR as an OCI artifact with every release, and its images (`ghcr.io/portus-gateway/controller`, `dataplane`, `ledger` and `idp`, `linux/amd64` and `linux/arm64`) are tagged with the same version, which the chart pins as its `appVersion`:

```bash
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.11.2 \
  --namespace portus --create-namespace --wait
```

The install prints next steps (`templates/NOTES.txt`). The README's Quick Start goes from here to a 200 with an echo backend.

The chart creates:

- the controller **Deployment** (`controller.replicas`, two by default: one leader serves, the others stand by; `strategy: Recreate`), its **PodDisruptionBudget** when there are two or more, and its ClusterIP **Service** (the gRPC config stream and `metrics`), which selects only the leader;
- the **GatewayClass** `controller.gatewayClassName` (default `portus-gateway`);
- the **ServiceAccount**, **ClusterRole** and **ClusterRoleBinding** for the controller, plus a Role for its leader-election Lease and its leader label;
- the mTLS **Secret** for the config stream (see below);
- a post-upgrade **Job** (`migrate-storage`) that rewrites stored Portus objects at `v1beta1` (see [`api-policy.md`](api-policy.md));
- with `aiGateway.enabled`, the **ledger** (Deployment, Service, admin token Secret, a PersistentVolumeClaim unless it stores in Postgres, a PodDisruptionBudget with two or more replicas); with `idp.enabled`, **portus-idp**;
- with `monitoring.*.enabled`, ServiceMonitors, a PodMonitor and a PrometheusRule (see [Prometheus Operator](#prometheus-operator));
- Portus's own **CRDs** (`portus-gateway.dev`): the policies (TrafficPolicy, CircuitBreakerPolicy, ConnectionPolicy, BasicAuthPolicy, APIKeyAuthPolicy, JWTAuthPolicy, ExtAuthPolicy, IPAllowlistPolicy, RequestBodySizeLimitPolicy, HealthCheckPolicy), GatewayParameters, the AI gateway's AIProvider, AIRoute and AIUsagePolicy, RequestFilter, and the identity provider's IdentityProvider, OIDCClient and Agent. They are chart templates, so `helm upgrade` upgrades them, and they carry `helm.sh/resource-policy: keep`, so `helm uninstall` leaves them (deleting a CRD deletes every object of its kind). `crds.install: false` leaves them to you. See [Upgrading](#upgrading).

Dataplanes are not chart objects. For every accepted Gateway the controller provisions a dataplane **Deployment** (`dataplane.replicasPerGateway` pods), a **Service** (`dataplane.service.type`, one port per listener) and a **PodDisruptionBudget** in the Gateway's namespace, all owned by the Gateway and garbage-collected with it. The `dataplane.*` values are the template for those objects. Generated objects are named `portus-<gateway>-<uid prefix>`, labelled `gateway.portus.dev/name` / `gateway.portus.dev/namespace` and `gateway.networking.k8s.io/gateway-name`, and carry the Gateway's `spec.infrastructure.labels` / `.annotations`. A Gateway's dataplane pods carry `gateway.portus.dev/name: <gateway name>` and `gateway.portus.dev/namespace: <gateway namespace>`. These two labels are stable, so a Service or NetworkPolicy of your own can select a Gateway's pods by them (`deploy/examples/idp-sso/gateway.yaml` does). A name longer than 63 characters keeps its first 54 characters plus `-` and 8 hex characters of its SHA-256. Each dataplane receives only its Gateway's config over the gRPC stream and has no Kubernetes API access. The Gateway's `status.addresses` is the Service's address (the LoadBalancer ingress once assigned, the ClusterIP otherwise), published once the controller can reach a ready dataplane through it.

### Upgrading

`helm upgrade` upgrades the controller, the chart's objects and Portus's CRDs; the controller then rolls every Gateway's dataplane. Pass your values with `-f` on every upgrade rather than `--reuse-values`, which ignores new chart defaults.

**From 0.9.0 to 0.10.0**: follow [`upgrade-0.10.md`](upgrade-0.10.md). Some objects change with the controller stopped; a plain `helm upgrade` leaves AIProviders without a type and AIRoutes without auth unserved.

**From 0.2.12 or earlier**, once: those charts installed the CRDs from `crds/`, which Helm never upgrades and does not own, so hand them to the release first or the upgrade fails with `invalid ownership metadata`:

```bash
# What deploy/helm/adopt-crds.sh <release> <namespace> does; release `portus` in namespace `portus` here.
for crd in $(kubectl get crd -o name | grep '\.portus-gateway\.dev$'); do
  kubectl label "$crd" app.kubernetes.io/managed-by=Helm --overwrite
  kubectl annotate "$crd" meta.helm.sh/release-name=portus meta.helm.sh/release-namespace=portus \
    helm.sh/resource-policy=keep --overwrite
done
helm upgrade portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version <new> -n portus -f my-values.yaml
```

A plain `helm upgrade` without the loop changes nothing and fails with `invalid ownership metadata`; run the loop and upgrade again.

**`v1alpha1` → `v1beta1`.** The CRDs moved to `v1beta1`. `v1alpha1` is still served, with the same schema and a deprecation warning, so existing objects and manifests keep working; `kubectl get` returns them as `v1beta1` once its discovery cache refreshes (up to 10 minutes; `kubectl api-resources` refreshes it now). Change `apiVersion: portus-gateway.dev/v1alpha1` to `v1beta1` in your manifests: a later release stops serving `v1alpha1`.

**To 0.8.0.** TimeoutPolicy, RetryPolicy, CORSPolicy and RateLimitPolicy are replaced by one `TrafficPolicy` (`portus-gateway.dev/v1alpha1`) that carries any of their settings. The 0.8 controller no longer reads the old kinds, so their objects stop applying when it starts. Convert them before upgrading, apply the new objects after the upgrade, then delete the old CRDs, which the upgrade leaves in place (`helm.sh/resource-policy: keep`):

| 0.7 | 0.8 `TrafficPolicy.spec` |
|---|---|
| `targetRef: X` (any of the four kinds) | `targetRefs: [X]` |
| TimeoutPolicy `timeout.requestTimeoutMs: 30000` | `timeouts.request: 30s` |
| TimeoutPolicy `timeout.backendRequestTimeoutMs` | `timeouts.backendRequest` |
| TimeoutPolicy `timeout.connectTimeoutMs` | `timeouts.connect` |
| RetryPolicy `retry.maxRetries: 2`, `retryOn: [connect-failure]` | `retry.attempts: 2` (connection failures are always retried; `retry.codes` adds response statuses) |
| CORSPolicy `cors` | `cors` (same fields; `maxAge` defaults to 5, as in the HTTPRoute CORS filter) |
| RateLimitPolicy `rateLimit` | `rateLimit` (unchanged) |

Policies of the four old kinds on the same target merge into one TrafficPolicy. A rule's own `timeouts` in the HTTPRoute now take precedence over the policy's, as these docs always said; 0.7 let a TimeoutPolicy override them.

```bash
kubectl delete crd timeoutpolicies.portus-gateway.dev retrypolicies.portus-gateway.dev \
  corspolicies.portus-gateway.dev ratelimitpolicies.portus-gateway.dev   # deletes their objects
```

Every policy kind's status is now GEP-713 `status.ancestors` (one entry per Gateway, with `Accepted` and `Programmed`) instead of `status.conditions`; scripts that read or wait on `status.conditions` of a policy should read `status.ancestors[*].conditions`.

#### From 0.8.3: AIRoute auth and the IdP kinds at v1beta1

AIRoute's `requireApiKey` is replaced by `auth.apiKeys`. The new CRD drops `requireApiKey` and the 0.8.3 CRD drops `auth.apiKeys`, so a route can't carry the new field before the upgrade, and loses the old one the moment the new CRD is in place: a plain `helm upgrade` opens every route that had `requireApiKey: true`. Upgrade with the controller stopped while the AIRoutes change. Its data planes keep serving their last config meanwhile, so the routes stay closed throughout (`tests/upgrade/idp-0.8.3.sh` asks a migrated route twice a second through all five steps and fails on any 200). Release `portus` in namespace `portus`, `<new>` the chart version:

```bash
CHART=oci://ghcr.io/portus-gateway/charts/portus-gateway
# 1. Stop the controller. Data planes keep serving their last config.
kubectl scale deployment -n portus -l app.kubernetes.io/component=controller --replicas=0
kubectl wait pod -n portus -l app.kubernetes.io/component=controller --for=delete --timeout=2m
# 2. List the AIRoutes to migrate (after the new CRD the field is gone), then apply the new AIRoute CRD.
kubectl get airoutes -A -o jsonpath='{range .items[?(@.spec.requireApiKey==true)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' > require-api-key.txt
helm template portus $CHART --version <new> --show-only templates/crds/airoute.yaml | kubectl apply --server-side --force-conflicts -f -
# 3. Each listed route accepts Portus API keys again.
while IFS=/ read -r ns name; do
  kubectl patch airoute -n "$ns" "$name" --type merge -p '{"spec":{"auth":{"apiKeys":{}}}}'
done < require-api-key.txt
# 4. MCP routes with auth.jwt and no tools source: give each toolsByGroup, toolsClaim or tools: Any.
kubectl get airoutes -A -o json | jq -r '.items[] | select(.spec.auth.jwt != null) | select([.spec.auth.jwt | has("toolsByGroup", "toolsClaim", "tools")] | any | not) | "\(.metadata.namespace)/\(.metadata.name)"'
# 5. Upgrade; this brings the controller back.
helm upgrade portus $CHART --version <new> -n portus -f my-values.yaml
```

For step 4, `toolsClaim: scope` reads tools from `scope` as 0.8.3 did, except that a token without the claim now gets no tools; `toolsByGroup` grants tools per group; `tools: Any` makes authentication the only gate. See [`docs/ai-gateway.md`](ai-gateway.md).

Update the source manifests as well (Git, Helm values, anything that re-applies AIRoutes): an AIRoute applied later with `requireApiKey` and no `auth.apiKeys` is open.

IdentityProvider, OIDCClient and Agent move to `v1beta1`, with nothing to do before upgrading. Every OIDCClient Secret, browser session and refresh token survives, and `v1alpha1` is still served for this release, so change `apiVersion` in your manifests before the next one. After the upgrade the three CRDs' `status.storedVersions` is `["v1alpha1", "v1beta1"]`: the next release's notes say how to move the stored objects before it drops `v1alpha1`.

**Going back to 0.8.3.** Don't use `helm rollback`. The 0.8.3 IdP CRDs don't list `v1beta1`, which is now in their `storedVersions`, so the API server refuses them and the rollback fails, but only after it has put back the 0.8.3 controller, data planes, portus-idp and AIRoute CRD. The 0.8.3 CRD prunes `auth.apiKeys`, so every migrated AIRoute is open. Instead, keep the new IdP CRDs (they still serve the `v1alpha1` that 0.8.3 reads) and reverse the AIRoute steps:

```bash
kubectl scale deployment -n portus -l app.kubernetes.io/component=controller --replicas=0
kubectl wait pod -n portus -l app.kubernetes.io/component=controller --for=delete --timeout=2m
kubectl get airoutes -A -o json | jq -r '.items[] | select(.spec.auth.apiKeys != null) | "\(.metadata.namespace)/\(.metadata.name)"' > api-keys.txt
helm template portus $CHART --version 0.8.3 --show-only templates/crds/airoute.yaml | kubectl apply --server-side --force-conflicts -f -
while IFS=/ read -r ns name; do
  kubectl patch airoute -n "$ns" "$name" --type merge -p '{"spec":{"requireApiKey":true}}'
done < api-keys.txt
helm upgrade portus $CHART --version 0.8.3 -n portus -f my-values.yaml --set crds.install=false
```

If `helm rollback` has already run, the routes are open now: run the `kubectl patch … requireApiKey` loop at once (with the list from step 2 of the upgrade, or from your manifests), then the last `helm upgrade` line to leave the failed release. 0.8.3's portus-idp reads the database the new version wrote: sessions and refresh tokens keep working. The CRDs keep their Helm ownership annotations, so a later upgrade with `crds.install` true (the default) manages them again.

### mTLS on the config stream

The stream between controller and dataplanes carries the compiled routing config, the Gateways' TLS private keys and auth credentials, so it is always encrypted and mutually authenticated, over TLS 1.3 only; there is no plaintext mode. The dataplanes' calls to the ledger use the same CA.

- With `grpcTls.secretName` empty, the chart generates a CA (`ca.crt`, `ca.key`) and a server certificate for the controller and ledger Services (SANs `<release>-portus-gateway-controller` and `<release>-portus-gateway-ledger`, each with `.<namespace>`, `.<namespace>.svc`, `.<namespace>.svc.cluster.local`; ten years) into the Secret `<release>-portus-gateway-grpc-tls`, and keeps it on every upgrade.
- To bring your own, set `grpcTls.secretName` to a Secret in the release namespace with `ca.crt` (the CA bundle), `ca.key` (the private key of the CA in the bundle that signs dataplane certificates), `tls.crt` and `tls.key` (a `serverAuth` certificate valid for the controller and ledger Service names, or `dataplane.controllerUrl` when set). The CA must be dedicated to Portus: any server certificate it issues for the controller's name can sign ledger grants, so a CA shared with other services lets them hand a Gateway another namespace's budgets. Upgrading from 0.9.0 with your own Secret: until `ca.key` is added, no dataplane certificate is issued and every dataplane's config stream stays down (dataplanes keep serving their last config). Then rotate `tls.crt`/`tls.key`, because 0.9.0 copied that key into every Gateway's namespace.
- Each dataplane has its own client certificate. The controller signs it with `ca.key`, with the URI SAN `spiffe://portus/ns/<namespace>/gateway/<name>` naming its Gateway, and writes it, its key and `ca.crt` into a Gateway-owned Secret (named like the Deployment) in the Gateway's namespace. `ca.key`, `tls.key` and the server certificate never leave the release namespace. A dataplane certificate is valid for `grpcTls.dataplaneCertValiditySeconds` (default one day) (at least 600) and is re-issued when a third of that is left, when `ca.crt` or the signing CA changes, or when it names another Gateway.
- The controller serves a dataplane only the Gateway its certificate names: a `StreamConfig` or `ReportApplied` call for any other Gateway is refused with `PermissionDenied`. A config stream ends when the certificate it was opened with expires, after 24 to 36 minutes at the latest (30 minutes ± 20 %, chosen per stream so dataplanes do not reconnect together), and at the first compile after its Gateway is deleted; the dataplane reconnects with its current certificate and keeps serving meanwhile. Applied state is kept per (Gateway, node), at most 256 nodes per Gateway.
- The ledger accepts only certificates that name a Gateway; the controller makes no ledger calls. A dataplane may sync, declare and report only for AIUsagePolicies in its Gateway's namespace and in the namespaces of AIRoutes attached to its Gateway. The controller states the latter in a grant it signs with its server key (valid 24 hours, re-signed with every config message) and sends with each config; the dataplane passes it on with each ledger call. The ledger counts a grant only when it is signed by a certificate of the CA bundle that names the controller as the dataplanes dial it (`PORTUS_GRANT_SIGNER`, set by the chart from `dataplane.controllerUrl` or the controller Service). A grant already issued stays valid until it expires, so after an AIRoute is detached from a Gateway, that Gateway can still use the AIRoute's namespace for up to 24 hours. If the controller is down for longer than a day, grants expire and each dataplane falls back to its own namespace's budgets until the controller is back (a Closed budget in another namespace then refuses requests). Any other policy is refused with `PermissionDenied`, and a call without a valid grant is limited to the Gateway's own namespace. Usage rows record the reporting Gateway in `node` (`<namespace>/<gateway>/<pod>`). The ledger checks each usage row on its own and drops (and counts, `ledger_records_out_of_scope_total`) a row whose request host is not a host of an AI route on that Gateway (the grant lists them; without a valid grant every row is dropped), whose key the ledger does not have or has under another tenant, or whose refusal names a budget outside those namespaces; the rest of the batch is stored. What it cannot check: a Gateway can still put usage of a real key on its own routes, and a row without a key (OAuth, or a JWT subject, whose row names the issuer) carries the tenant from token claims, by design: the ledger has no record of them to check against. A row for a key revoked or expired between the request and the report (a second normally, longer during a ledger outage) is dropped too.
- The renewal loop checks every Gateway the controller holds (every tenth of the validity, 1 to 10 minutes), finds its Secret by the name the provisioner gave it, and skips and logs a Secret it cannot read or write.
- The controller, the ledger and the dataplanes re-read their certificate files every 10 s, so a renewed certificate is used without a restart (kubelet takes up to about a minute to update a mounted Secret). Open connections keep their handshake. Each exports `portus_cert_expiry_timestamp_seconds` (label `cert`: `server` for the controller and ledger, `client` for a dataplane).
- TLS handshakes run after the connection is accepted, each with a 10 s timeout; a connection is closed at once when 256 handshakes are in flight, or `grpcTls.maxHandshakesPerAddress` (default 16) from its address. Dataplanes behind one SNAT address (a node's pods, or a NAT gateway in front of a remote cluster) share that limit: raise it if their reconnects after a controller restart are refused. After the handshake, one client certificate (one Gateway) may hold 1024 connections, each with at most 32 concurrent streams. Failed handshakes, closed connections and refused calls are logged at most once per 10 s, with a count of the lines held back.
- Restrict `pods/exec` (and `pods/attach`, `pods/portforward` to the health port is harmless) on dataplane pods to cluster operators. A dataplane pod holds its Gateway's credentials: the mounted client certificate and key, and the cached config in `/var/cache/portus`, with every TLS private key and Basic or API-key credential its routes use, including those another namespace granted it through a ReferenceGrant. Exec into the pod reads all of them.

**Rotating the CA.** `ca.crt` may hold two CAs, so a rotation has an overlap. With `S=<release>-portus-gateway-grpc-tls` in the release namespace:

1. Make a new CA (`new-ca.crt`, `new-ca.key`) and put both CAs in the bundle: `kubectl -n portus patch secret $S -p "{\"data\":{\"ca.crt\":\"$(cat old-ca.crt new-ca.crt | base64 -w0)\"}}"`. The controller re-issues every dataplane Secret with the two-CA bundle. Wait until every component trusts both (about two minutes).
2. Switch signing to the new CA and serve a server certificate it signed: patch `ca.key` with `new-ca.key` and `tls.crt`/`tls.key` with a certificate for the same Service names signed by the new CA. The controller re-issues every dataplane certificate under the new CA; the controller and ledger pick up their new server certificate. Wait 36 minutes (the config stream's maximum age): a dataplane's ledger grant is signed by the server certificate, and each dataplane gets one signed by the new certificate when its stream next reconnects. Dropping the old CA sooner limits a Gateway to its own namespace's budgets until then.
3. Drop the old CA: patch `ca.crt` with `new-ca.crt` alone.

Do not change `ca.key` and `ca.crt` in one step: a dataplane that has not yet received the new bundle cannot reconnect until it does.

### Sizing and exposing each Gateway

The `dataplane.*` values apply to every Gateway. To size or expose one Gateway (or every Gateway of a class) differently, create a `GatewayParameters` (`portus-gateway.dev/v1alpha1`) and reference it. The operator owns the class's parameters; Gateway owners may only size their own Gateway:

```yaml
# The operator: defaults for every Gateway of the class, kept in the controller's namespace.
apiVersion: portus-gateway.dev/v1alpha1
kind: GatewayParameters
metadata: {name: class-defaults, namespace: portus}
spec:
  replicas: 2
  service:
    type: LoadBalancer            # ClusterIP, NodePort or LoadBalancer
    annotations: {service.beta.kubernetes.io/aws-load-balancer-type: nlb}
    loadBalancerClass: service.k8s.aws/nlb
    externalTrafficPolicy: Local  # Cluster or Local
  nodeSelector: {pool: edge}
  tolerations: [{key: dedicated, operator: Equal, value: edge, effect: NoSchedule}]
  allowStaticAddresses: false     # true lets Gateways pick their load balancer IP
  allowGatewayExposureAnnotations: false   # true lets Gateway infrastructure.annotations steer the load balancer
---
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: {name: portus-gateway}
spec:
  controllerName: github.com/Portus-Gateway/Portus
  parametersRef: {group: portus-gateway.dev, kind: GatewayParameters, name: class-defaults, namespace: portus}
---
# A Gateway owner: sizing for one Gateway, in the Gateway's namespace.
apiVersion: portus-gateway.dev/v1alpha1
kind: GatewayParameters
metadata: {name: busy, namespace: infra}
spec:
  autoscaling: {minReplicas: 2, maxReplicas: 10, targetCPUUtilizationPercentage: 70}   # or replicas: 3
  resources:
    requests: {cpu: "1", memory: 512Mi}
    limits: {memory: 1Gi}
  service:
    type: ClusterIP               # may only narrow the class's type
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: infra}
spec:
  gatewayClassName: portus-gateway
  infrastructure:
    parametersRef: {group: portus-gateway.dev, kind: GatewayParameters, name: busy}
  listeners: [{name: http, port: 80, protocol: HTTP}]
```

- **Who sets what.** Where the pods run and how the Service is exposed are the operator's: `nodeSelector`, `tolerations`, `service.annotations`, `service.loadBalancerClass`, `service.externalTrafficPolicy`, `allowStaticAddresses` and `allowGatewayExposureAnnotations` are honoured only from the GatewayClass's parameters. A Gateway's own GatewayParameters that sets one leaves the Gateway `Accepted: False`, reason `InvalidParameters`, naming the field. `replicas`, `autoscaling` and `resources` may be set at either level. A Gateway's `service.type` may only narrow the class's (or the chart's) type, LoadBalancer → NodePort → ClusterIP; a wider one is `InvalidParameters`. Keep the class's GatewayParameters in the controller's namespace, where Gateway owners cannot edit it.
- **Precedence.** A Gateway's `infrastructure.parametersRef` (a GatewayParameters in the Gateway's namespace) overrides its GatewayClass's `parametersRef` (which must set `namespace`), which overrides the chart's `dataplane.*` values, field by field: a field left out comes from the next level. `service` fields override one by one, and a Gateway that changes `service.type` drops the class's fields the new type cannot carry (`loadBalancerClass` off LoadBalancer, `externalTrafficPolicy` on ClusterIP). `replicas` and `autoscaling` are one choice, taken from the highest level that sets either.
- **Merging with the chart.** `resources` replaces the chart's `dataplane.resources`. `service.annotations` are added to the chart's `dataplane.service.annotations`, and the chart's win on the same key, so a class cannot drop a scheme the chart sets (an internal load balancer, say). The chart sets no node selector or tolerations, so the class's are the only ones. The Gateway's `infrastructure.annotations` are added to the Service, except keys under load balancer and IP prefixes (`service.beta.kubernetes.io/`, `service.kubernetes.io/`, `metallb.universe.tf/`, `external-dns.alpha.kubernetes.io/`, `cloud.google.com/`, `networking.gke.io/`, `kube-vip.io/`, `lbipam.cilium.io/`, `io.cilium/`), which reach the Service only when the class's parameters set `allowGatewayExposureAnnotations: true`. The Gateway's `Accepted` message names the keys it held back; the Deployment and pods still carry every key.
- **Autoscaling** creates a HorizontalPodAutoscaler on CPU (named like the Deployment, owned by the Gateway) and leaves the Deployment's replica count to it. It needs metrics-server and a CPU request (from `resources` or the chart). The PodDisruptionBudget keeps one pod available when the floor (`minReplicas` or `replicas`) is above 1, and none at 1, so a single-pod Gateway can still be drained. A new autoscaled Gateway starts at `minReplicas`. Switching from fixed replicas keeps the running pods until the HPA acts; switching back deletes the HPA.
- **A reference that does not resolve** (missing or deleted object, another kind, a GatewayParameters that fails validation, a class-only field set by a Gateway, `loadBalancerClass` without a LoadBalancer Service, `externalTrafficPolicy` on a ClusterIP Service, autoscaling without a CPU request) leaves the Gateway `Accepted: False`, reason `InvalidParameters`, with the reason in the message. When the GatewayClass's own reference fails, the GatewayClass is also `Accepted: False`, reason `InvalidParameters`. The Gateway keeps its last provisioned dataplane, serving, and its `status.addresses` until the reference resolves again.
- **GatewayParameters cannot be listed** (CRD not installed, ClusterRole without `list`/`watch` on `gatewayparameters`): Gateway status waits up to 60 s for the first list after a controller start, then the controller logs an error naming the CRD and RBAC. Gateways without a `parametersRef` go ahead; those with one, and GatewayClasses with one, are `Accepted: False`, reason `InvalidParameters`, saying the kind cannot be listed.
- **A failed write** of the Deployment, Service, PodDisruptionBudget or HPA (an immutable field changed, a quota) leaves the Gateway `Programmed: False`, reason `Invalid`, with the API server's message, and is retried.
- **Static address.** A Gateway `spec.addresses` entry of type `IPAddress` with a value becomes the Service's `loadBalancerIP`, only when the class's parameters set `allowStaticAddresses: true`; otherwise the Gateway is `Programmed: False`, reason `AddressNotUsable`, and gets an assigned address. When allowed, the Gateway is `Programmed` with that address once the load balancer reports it; until then `Programmed: False`, reason `AddressNotAssigned`, and `AddressNotUsable` when the load balancer assigned another address, the Service is not a LoadBalancer, or the entries cannot be honoured (a Hostname with a value, more than one IP). An address type other than `IPAddress` and `Hostname` leaves the Gateway `Accepted: False`, reason `UnsupportedAddress`.

### Cloud LoadBalancers

`dataplane.service.type` defaults to `LoadBalancer`, so every Gateway gets its own external address from the cloud provider. `dataplane.service.annotations` (rendered onto every generated Service) carries provider settings such as the load balancer type or scheme. Node security groups must allow every Gateway listener port from the VPC CIDR: ClusterIP traffic between nodes uses the node network, and a group that only allows the NodePort range shows up as intermittent 502s (same-node requests work, cross-node ones do not). The controller talks only to the Kubernetes API and needs no cloud IAM permissions; `serviceAccount.annotations` is there for clusters that require an identity on every pod.

### Helm values reference

Every value, its default and what it does: [`helm-values.md`](helm-values.md), generated from the comments in `deploy/helm/values.yaml` (`make values-reference`; CI fails while the two differ).

### The ledger's data

With `aiGateway.enabled`, portus-ledger holds API keys, budget counters and usage rows.
Usage rows older than `aiGateway.ledger.retention` (default `90d`) are deleted at start
and daily after that.

**SQLite (default).** One replica on a PVC (`<release>-portus-gateway-ledger`). The PVC,
like portus-idp's, carries `helm.sh/resource-policy: keep`: `helm uninstall` leaves it,
and a reinstall under the same release name uses it again. Delete it by hand to drop the
data. Nothing to do on upgrade.

Back up and restore (the image has no shell, so copy the files through a helper pod).
Copy the write-ahead log with the database: a stopped ledger can leave recent writes in
`ledger.db-wal`, and the database file alone misses them.

```bash
NS=portus; PVC=portus-portus-gateway-ledger   # <release>-portus-gateway-ledger
helper() {
  kubectl run ledger-backup -n $NS --image=alpine:3.21 --restart=Never \
    --overrides='{"spec":{"securityContext":{"runAsUser":1000,"fsGroup":1000},"volumes":[{"name":"d","persistentVolumeClaim":{"claimName":"'$PVC'"}}],"containers":[{"name":"c","image":"alpine:3.21","command":["sleep","600"],"volumeMounts":[{"name":"d","mountPath":"/data"}]}]}}'
  kubectl wait -n $NS pod/ledger-backup --for=condition=Ready
}
# Back up: stop writes, copy the database and its log, start again.
kubectl scale deploy -n $NS $PVC --replicas=0
kubectl wait pod -n $NS -l app.kubernetes.io/component=ledger --for=delete
helper
kubectl exec -n $NS ledger-backup -- sh -c 'cd /data && tar -cf - ledger.db*' > ledger-backup.tar
kubectl delete pod -n $NS ledger-backup
kubectl scale deploy -n $NS $PVC --replicas=1
# Restore: the same with the files going the other way.
kubectl scale deploy -n $NS $PVC --replicas=0
kubectl wait pod -n $NS -l app.kubernetes.io/component=ledger --for=delete
helper
kubectl exec -i -n $NS ledger-backup -- sh -c 'cd /data && rm -f ledger.db* && tar -xf - && rm -f ledger.db-shm' < ledger-backup.tar
kubectl delete pod -n $NS ledger-backup
kubectl scale deploy -n $NS $PVC --replicas=1
```

**Postgres (two or more replicas).** Set `aiGateway.ledger.storage.postgres.url`
(`postgres://USER@HOST:5432/DATABASE`, no password), `.passwordSecret` (a Secret in the
release namespace) and either `.tls.caSecret` (the CA that signed the server's
certificate) or `.tls.plaintext: true` (test databases only), then
`aiGateway.ledger.replicas: 2`. The ledger creates its tables on start; the replicas
share keys, budget counters and usage, a PodDisruptionBudget keeps one up and they prefer
different nodes. The chart refuses more than one replica without Postgres. Back up with
your database's tools (`pg_dump -Fc`, `pg_restore --clean`, or your operator's backups);
the ledger's tables are in the user's default schema (`public` unless you changed it), so
give the ledger a database of its own.

Requirements for more than one replica:
- **Synchronous replication if Postgres fails over.** The ledger trusts what Postgres
  acknowledged. A failover to an asynchronous standby loses the writes it had not received:
  a revoke there makes a revoked key live again, and budget spend and usage rows go missing.
  The ledger logs an error and counts `ledger_key_version_regressions_total` when the stored
  key version goes backwards, and keeps serving the newer snapshot it holds until a key
  changes; revoke the affected keys again after such a failover.
- **Synchronised clocks (NTP) on every node.** Budget windows end at the replica's clock, so
  replicas that disagree split spend near a window boundary between two windows, and the key
  version is taken from the clock.

A replica that cannot reach Postgres for three key refreshes (3 s) ends its key streams and
refuses new ones, so data planes move to a replica that sees revokes made elsewhere; it fails
`/readyz` meanwhile (probed every 2 s, out of the Service after two failures). A revoke made
through another replica then reaches every data plane within about 13 s: 3 s for the cut
replica to give up on the store, up to 4 s for it to leave the Service (a data plane that
reconnects to it before then is refused and tries again), a reconnect within 5 s and the
next refresh. Measured on k3d: 3.1 and 3.3 s (9.2 s with a 10 s readiness probe).

A rollout or node drain loses nothing. On SIGTERM a replica ends its key streams at once
(its data planes reconnect to another replica), fails `/readyz` and keeps serving syncs
and usage for 5 s while the Service drains, then gives calls in flight up to 15 s more
(20 s in all, inside the default 30 s grace period) and closes the store. A data plane resends
a sync or usage batch whose answer it did not get, and the ledger applies each once.
Measured on k3d with two replicas: a replica deleted under four request loops refused
none, and the ledger's spend equalled tokens served.

Restore with the ledger scaled to 0, then scale it back:

```bash
kubectl scale deploy -n $NS portus-portus-gateway-ledger --replicas=0
kubectl wait pod -n $NS -l app.kubernetes.io/component=ledger --for=delete
pg_restore --clean --if-exists -d "$DATABASE" ledger.dump    # your database's own tooling
kubectl scale deploy -n $NS portus-portus-gateway-ledger --replicas=2
```

A ledger left running through a restore keeps writing over the restored rows, and it
publishes only key versions newer than the one it holds, so its data planes would keep the
pre-restore keys until the restored version caught up. Started after the restore, the
replicas read the restored keys, and each data plane takes the first snapshot of its new
stream whatever its version; the next key change moves the version past the clock.

**From SQLite to Postgres.** `portus-ledger migrate` copies a SQLite ledger into an
empty Postgres database in one transaction: API keys (by hash, so issued keys keep
working), budget policies and counters, usage rows and undelivered webhook events. It
refuses a database that already holds ledger data, and a failure leaves Postgres as it
was. It opens the SQLite file read-only; a file from an older ledger is refused with the
step it needs (start this version's ledger on it once, which brings it up to date). Stop the ledger, run it once in a pod that mounts the SQLite PVC and has the
Postgres settings, then upgrade the release to Postgres:

```bash
NS=portus; LEDGER=portus-portus-gateway-ledger; IMAGE=$(kubectl get deploy -n $NS $LEDGER -o jsonpath='{.spec.template.spec.containers[0].image}')
kubectl scale deploy -n $NS $LEDGER --replicas=0
kubectl wait pod -n $NS -l app.kubernetes.io/component=ledger --for=delete
# The password comes from its Secret, never the command line. With a CA Secret instead of
# plaintext, mount it and set LEDGER_POSTGRES_CA_FILE in place of LEDGER_POSTGRES_PLAINTEXT.
kubectl run ledger-migrate -n $NS --image="$IMAGE" --restart=Never --overrides='{"spec":{
  "securityContext":{"runAsUser":1000,"fsGroup":1000},
  "volumes":[{"name":"d","persistentVolumeClaim":{"claimName":"'$LEDGER'"}}],
  "containers":[{"name":"m","image":"'$IMAGE'","args":["migrate","/data/ledger.db"],
    "volumeMounts":[{"name":"d","mountPath":"/data"}],
    "env":[{"name":"LEDGER_POSTGRES_URL","value":"postgres://ledger@postgres:5432/ledger"},
           {"name":"LEDGER_POSTGRES_PASSWORD","valueFrom":{"secretKeyRef":{"name":"ledger-pg","key":"password"}}},
           {"name":"LEDGER_POSTGRES_PLAINTEXT","value":"true"}]}]}}'
kubectl wait -n $NS pod/ledger-migrate --for=jsonpath='{.status.phase}'=Succeeded --timeout=10m
kubectl logs -n $NS ledger-migrate          # rows copied per table
kubectl delete pod -n $NS ledger-migrate
helm upgrade portus deploy/helm -n $NS --reuse-values \
  --set aiGateway.ledger.storage.postgres.url=postgres://ledger@postgres:5432/ledger \
  --set aiGateway.ledger.storage.postgres.passwordSecret.name=ledger-pg \
  --set aiGateway.ledger.storage.postgres.tls.plaintext=true --set aiGateway.ledger.replicas=2
```

The SQLite PVC stays (it is kept on uninstall too) until you delete it.

## Building Images

Each image builds from `rust:1.98-alpine` with musl. `deploy/docker/Dockerfile.{controller,dataplane,ledger,idp}` are the release builds (a `FROM scratch` final stage: no shell, no libc, the binary running as UID 1000); the `.dev` variants build the debug profile on Alpine for fast iteration. BuildKit cache mounts keep the cargo registry and target directory between builds, one target cache per checkout, so every build needs `--build-arg WORKTREE="$PWD"`.

```bash
make build                # all four release images, tagged portus-gateway/{controller,dataplane,ledger,idp}:dev
docker buildx build --platform linux/amd64 --build-arg WORKTREE="$PWD" -t my-registry/portus-controller:x -f deploy/docker/Dockerfile.controller .
```

Cross-architecture builds go through QEMU and are slow (the release workflow avoids this by building each architecture on a native runner). To run your own images, override `controller.image.*`, `dataplane.image.*`, `aiGateway.ledger.image.*` and `idp.image.*`.

### Releasing

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`: the CI tests and clippy first, then native `linux/amd64` and `linux/arm64` image builds pushed by digest and joined into one manifest list (`X.Y.Z` and `latest`), signed with cosign and carrying an SBOM and provenance, the chart pushed to `oci://ghcr.io/portus-gateway/charts/portus-gateway`, and a GitHub release with the install commands. The workflow refuses a tag whose version differs from the chart's `version` and `appVersion` in `deploy/helm/Chart.yaml`.

## k3d Local Development

### Cluster Creation

The Makefile handles cluster creation with the correct port mappings:

```bash
make k3d-up
```

This creates a k3d cluster named `portus-local` with ports 80, 443, 8080, 8090, 8443, and 8883 forwarded from the host to the k3d load balancer. It also disables Traefik (k3s's default ingress controller) since Portus replaces it.

To create the cluster manually:

```bash
k3d cluster create portus-local \
  -p "80:80@loadbalancer" \
  -p "443:443@loadbalancer" \
  -p "8080:8080@loadbalancer" \
  -p "8090:8090@loadbalancer" \
  -p "8443:8443@loadbalancer" \
  -p "8883:8883@loadbalancer" \
  --k3s-arg "--disable=traefik@server:0" \
  --wait
```

### Dev Loop

The typical development cycle is build, import, deploy:

```bash
# Build images
make build

# Deploy (imports images into k3d, installs CRDs, runs helm upgrade)
make deploy
```

If you want unique tags to force image pulls (useful when debugging caching issues):

```bash
TAG="dev-$(date +%s)"
docker build --build-arg WORKTREE="$PWD" -t portus-gateway/controller:$TAG -f deploy/docker/Dockerfile.controller .
docker build --build-arg WORKTREE="$PWD" -t portus-gateway/dataplane:$TAG -f deploy/docker/Dockerfile.dataplane .
k3d image import portus-gateway/controller:$TAG portus-gateway/dataplane:$TAG -c portus-local
helm upgrade --install portus deploy/helm --namespace portus \
  --set controller.image.repository=portus-gateway/controller --set controller.image.tag=$TAG --set controller.image.pullPolicy=Never \
  --set dataplane.image.repository=portus-gateway/dataplane --set dataplane.image.tag=$TAG --set dataplane.image.pullPolicy=Never \
  --set dataplane.service.type=ClusterIP --set dataplane.replicasPerGateway=1 \
  --wait
```

`pullPolicy=Never` keeps Kubernetes from pulling the chart's default `ghcr.io` images instead of the ones imported into k3d. The default mTLS path runs locally too; nothing needs to be disabled.

### Teardown

```bash
make k3d-down    # deletes the k3d cluster
make clean       # alias for k3d-down
```

## Environment Variables

### Controller

| Variable | Default | Description |
|----------|---------|-------------|
| `RUST_LOG` | `info` | Log level. Supports `env_logger` filter syntax. |
| `GATEWAY_CLASS_NAME` | `portus-gateway` | Name of the GatewayClass this controller manages. Only Gateways referencing this class are reconciled. |
| `CONTROLLER_NAME` | `github.com/Portus-Gateway/Portus` | Controller name string set in the GatewayClass spec. |
| `PORTUS_GRPC_PORT` | `50051` | Port the config stream listens on. The chart sets it from `controller.grpcPort`. |

The dataplane template the provisioner uses comes from `PORTUS_DATAPLANE_*` variables plus `PORTUS_CONTROLLER_ADDR`, `PORTUS_GRPC_TLS_SECRET` and `PORTUS_NAMESPACE` (downward API), all rendered by the chart from the `dataplane.*` and `grpcTls.*` values; they are not meant to be set by hand.

The controller listens for the config stream on `[::]:$PORTUS_GRPC_PORT` (default 50051); the chart sets it from `controller.grpcPort`, along with the Service port and the address the dataplanes dial.

### Dataplane

| Variable | Default | Description |
|----------|---------|-------------|
| `RUST_LOG` | `info` | Log level. |
| `CONTROLLER_ADDR` | `portus-controller:50051` | gRPC address of the controller. The Helm chart auto-generates this from the controller Service name and port. |
| `L4_IDLE_TIMEOUT_SECS` | `3600` | Idle timeout for L4 sessions (SNI mux passthrough/terminate, TCPRoute). A session is closed only when neither direction has carried bytes for this long, so long-lived protocols such as MQTT stay up as long as they exchange keepalives. |
| `UDP_IDLE_TIMEOUT_SECS` | `60` | Idle timeout for UDPRoute client sessions (one per client source address per listener port). A client that stays quiet this long gets a fresh backend choice on its next datagram. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | OTLP/gRPC collector; set turns tracing on. The other standard `OTEL_*` variables apply too: see [Tracing](#tracing). |
| `PORTUS_BODY_BUFFER_MIB` | `256` | MiB of request bodies held at once for AI body scanning; past it 503 with `Retry-After`. The provisioner sets it from `dataplane.bodyBufferMiB`. |
| `PORTUS_DRAIN_DELAY_SECONDS` | `5` | How long the data plane keeps accepting new connections after SIGTERM while reporting unready, so the Service and load balancers drop it before it stops accepting. The provisioner sets it from `dataplane.drainDelaySeconds`. |
| `PORTUS_DRAIN_SECONDS` | `25` | Standalone mode. How long it then waits for requests and TCP sessions already in flight. |
| `PORTUS_TERMINATION_GRACE_SECONDS` | `35` | The pod's `terminationGracePeriodSeconds`; the provisioner sets both to the delay plus 30. The data plane refuses to start unless delay + drain is less than this, or if any of the three is not a whole number of seconds. |
| `PORTUS_CONFIG_CACHE` | unset | File that keeps the last applied config (up to 8 MiB encoded; 1,000 routes and 100 certificates take about 1 MiB), so a container restarted while the controller is unreachable serves it. The provisioner sets it to `/var/cache/portus/config.pb` on a memory-backed emptyDir (20 MiB limit, which counts against the pod's memory limit); the file holds TLS private keys, so keep it off disk. A larger config is served but not cached. |

On provisioned dataplanes the delay comes from `dataplane.drainDelaySeconds` and the drain limit is the default; `PORTUS_DRAIN_SECONDS` applies to standalone mode only.

## Reserved ports

Every dataplane binds health on 8081 and metrics on 9090, whatever its Gateway asks for. A listener on either port is not served: it reports `Accepted: False` with reason `PortUnavailable`. Pick any other port.

## Health Checks

The dataplane exposes health and readiness endpoints on port 8081:

- **`/healthz`** -- always returns 200. The process is alive.
- **`/readyz`** -- returns 200 once the dataplane has applied its first config, until it starts draining on SIGTERM. Returns 503 before the first config and while draining.

Readiness does not depend on the controller. A dataplane whose stream to the controller is down keeps serving its last config, Ready, for as long as the controller is away; the stream reconnects on its own. A controller outage therefore shows only in the metrics (`grpc_stream_connected`, see [Key Metrics to Alert On](#key-metrics-to-alert-on)), never as a Gateway leaving its Service. A dataplane container that restarts in that time (an OOM kill, a liveness failure) serves the last config it applied, kept in its pod's memory-backed `PORTUS_CONFIG_CACHE`, when the controller cannot be reached or answers without a config for 10 s; a new pod has no cache and waits for the controller. A dataplane the controller refuses (`PermissionDenied` or `Unauthenticated`) never serves the cache. If it has no config from the controller yet (a fresh start, or serving the cache), it deletes the cache, goes unready and exits 1 after the drain delay. If it does, it keeps serving that config, stays Ready, logs the refusal and retries; `proxy_watcher_errors_total{watcher="grpc_config_refused"}` counts refusals. A config that cannot be cached (over 8 MiB, a write error) removes the cache file, so a restart never serves an older config.

On SIGTERM (a rollout, a scale-down, a node drain) a pod reports 503 on `/readyz` at once but keeps accepting new connections for 5 s (`dataplane.drainDelaySeconds`), while the Service and load balancers stop sending it traffic. It then closes its listening sockets, so a late client is refused and retries elsewhere; a connection the kernel had queued but the pod had not yet accepted may be reset instead. It closes its UDP ports at the same moment (a UDPRoute session has no end to wait for, so its client's next datagram goes to another pod), lets idle keep-alive connections close and requests, TCPRoute and TLSRoute connections in flight finish, and exits 0 once they have, or 1 after 25 s more. Rollouts therefore neither refuse new connections nor lose requests that had already reached the pod; a TCP session longer than the drain is cut.

With `dataplane.replicasPerGateway` of 2 or more, a Gateway's pods prefer different nodes (pod anti-affinity on `kubernetes.io/hostname`) and spread across zones (`topology.kubernetes.io/zone`, `ScheduleAnyway`). Both are preferences: pods still schedule when there are fewer nodes or zones than replicas.

On cold start, the dataplane waits up to 60 seconds for the first config from the controller. If no config arrives within that deadline, the process exits with an error. This prevents the dataplane from starting with an empty route table.

## What the controller reads from Secrets and ConfigMaps

The controller watches every Secret's and ConfigMap's name (metadata only) and holds the data only of those a Gateway, ListenerSet, policy, AIProvider, IdentityProvider or the chart references. A change to any other Secret or ConfigMap costs no fetch and no recompile. `portus_controller_{secrets,configmaps}_cached` and `_referenced` on the controller's `/metrics` count them.

- A referenced object's data is fetched when its watch reports a change, each GET cut at 10 s and at most 8 at a time. A fetch that fails keeps the last copy and is retried with backoff (1 s doubling to 30 s) until it succeeds or nothing references the object.
- Every watch call lasts at most 60 s. A connection cut without a reset (a network partition) is noticed within about a minute, and the watch resumes or relists. After a relist, the data of every object the list no longer returns is dropped, as a delete would be: a credential deleted while the controller was cut off stops working once it reconnects.
- A BackendTLSPolicy whose CA ConfigMap is missing or was dropped denies its backend (5xx) until the CA can be read again.
- The leader also gives up its Lease after 10 s without a renewal (see Which controller replica leads), so a partition longer than that hands over to the standby, which lists everything afresh.

## RBAC

The controller's ClusterRole (`deploy/helm/templates/controller-rbac.yaml`) grants only the verbs the controller calls. A watch needs `list` and `watch`; status is written by server-side apply (`patch` on `/status`); an apply that creates its object needs `create` as well. The objects the controller creates carry owner references, and Kubernetes garbage-collects them with their owner; it deletes only a Gateway's HPA when the Gateway leaves autoscaling and an IdentityProvider's issuer HTTPRoute.

| API group | Resources | Verbs | Why (code) |
|---|---|---|---|
| `gateway.networking.k8s.io` | gatewayclasses, gateways, listenersets, httproutes, grpcroutes, tlsroutes, tcproutes, udproutes, referencegrants, backendtlspolicies | list, watch | each kind's controller (`main.rs`, `registry::controller`/`spec_controller`) |
| `gateway.networking.k8s.io` | the same kinds' `/status`, except referencegrants | patch | `status::patch_status` from each kind's reconciler |
| `gateway.networking.k8s.io` | gateways/finalizers | update | the provisioner's Deployment, Service, PDB, HPA and data plane certificate Secret carry an owner reference to their Gateway with `blockOwnerDeletion: true`; where the OwnerReferencesPermissionEnforcement admission plugin is on (OpenShift), setting one needs `update` on the owner's finalizers (`provisioner.rs`) |
| `portus-gateway.dev` | identityproviders/finalizers, oidcclients/finalizers | update | the same, for an IdentityProvider's Secrets and HTTPRoute (`identity_provider.rs`) and an OIDCClient's Secret (`oidc_client.rs`) |
| `gateway.networking.k8s.io` | httproutes | create, patch, delete | the HTTPRoute that routes an IdentityProvider's issuer URL to portus-idp (`identity_provider.rs`, server-side apply; deleted with its issuer) |
| `portus-gateway.dev` | the 18 Portus kinds (policies, RequestFilter, GatewayParameters, AIProvider, AIRoute, AIUsagePolicy, IdentityProvider, OIDCClient, Agent) | list, watch | each kind's controller (`main.rs`) |
| `portus-gateway.dev` | their `/status` | patch | `policy_status.rs`, `ai_provider.rs`, `ai_route.rs`, `request_filter.rs`, `identity_provider.rs`, `oidc_client.rs`, `agent.rs` |
| `""` | services | list, watch, create, patch | the Service controller and the Gateway controller's owned Services; the provisioner applies each Gateway's dataplane Service (`provisioner.rs`) |
| `apps` | deployments | get, list, watch, create, patch | the Gateway controller's owned Deployments; the provisioner reads and applies each dataplane Deployment |
| `autoscaling` | horizontalpodautoscalers | create, patch, delete | the provisioner applies a Gateway's HPA, and deletes it when the Gateway leaves autoscaling (`provisioner.rs`) |
| `policy` | poddisruptionbudgets | create, patch | the provisioner applies each dataplane PDB (nothing watches them) |
| `""` | secrets | get, list, watch, create, patch, update | list/watch: names only, cluster-wide (`reconcilers/referenced.rs`); get: the data of referenced Secrets, the gRPC TLS source the data plane certificates are issued from, each Gateway's data plane certificate (`dataplane_identity.rs`), IdentityProvider and OIDCClient Secrets; create/update: IdentityProvider signing keys and OIDCClient credentials; patch: the provisioner's per-Gateway data plane certificate and portus-idp's config Secret |
| `""` | configmaps | get, list, watch | list/watch: names only, cluster-wide; get: the CA bundles a Gateway, BackendTLSPolicy or IdentityProvider names |
| `certificates.k8s.io` | clustertrustbundles | get | an IdentityProvider's workload CAs (`identity_provider.rs`) |
| `""` | namespaces | get, list, watch | namespace labels for `allowedRoutes`/`allowedListeners` selectors (Namespace controller); get: `oidc_client.rs` when the label cache has not seen the namespace |
| `discovery.k8s.io` | endpointslices | list, watch | backend endpoints (EndpointSlice controller) and dataplane address publication (Gateway controller) |
| `coordination.k8s.io` (Role, release namespace) | leases | get, create, patch | leader election (`leader_election.rs`) |
| `""` (Role, release namespace) | pods | patch | the leader label on the controller's own pod (`leader_election.rs`) |

## Monitoring

### Prometheus Metrics

The dataplane exposes Prometheus metrics on port 9090. The dataplane pods are annotated with `prometheus.io/scrape: "true"` and `prometheus.io/port` for automatic discovery.

The controller serves its own metrics on `:8082/metrics`: per-kind reconcile counters, `portus_controller_compiles_total` and `portus_controller_compile_panics_total`, `portus_controller_slice_sends_total{gateway}` (config slices sent to a Gateway's data planes; one per change of that Gateway's slice), and `portus_controller_{secrets,configmaps}_cached` / `_referenced` (objects whose data the controller holds, and existing objects something references; equal once every reference resolved).

#### Available Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `proxy_requests_total` | Counter | `host`, `status`, `protocol` | Total proxied requests |
| `proxy_request_duration_seconds` | Histogram | `host`, `protocol` | Request latency. Buckets: 1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 5s, 30s |
| `proxy_routes_loaded` | Gauge | -- | Number of routes in the current route map |
| `proxy_endpoints_loaded` | Gauge | `service` | Number of endpoints per backend service |
| `proxy_watcher_errors_total` | Counter | `watcher` | Config-path errors: `grpc_config_stream` (stream dropped), `config_validation` (config refused: it failed critical validation or has another schema major; the data plane keeps its last good config and reports the refusal to the controller) |
| `proxy_tls_cert_expiry_seconds` | Gauge | -- | TLS certificate expiry as unix timestamp |
| `proxy_upstream_connect_errors_total` | Counter | `service` | Upstream connection failures per service |
| `proxy_rate_limit_rejected_total` | Counter | `host` | Rate limit rejections; the `host` label carries the route's backend service, matching `proxy_requests_total` |
| `proxy_circuit_breaker_state` | Gauge | `service` | Circuit breaker state per service: 0=closed, 1=open, 2=half-open |
| `config_last_update_timestamp` | Gauge | -- | Unix timestamp of the last config update from the controller |
| `grpc_stream_connected` | Gauge | -- | 1 if the gRPC stream to the controller is connected, 0 if disconnected |
| `proxy_ledger_connected` | Gauge | `stream` | AI gateway only. `keys`: 1 while the key-snapshot stream to the ledger is open (held all the time). `usage`: 1 when the last usage report reached the ledger (0 until the first one does) |
| `proxy_ledger_pending_records` | Gauge | -- | Usage records buffered for the ledger and not yet sent |
| `proxy_ledger_records_sent_total` | Counter | -- | Usage records the ledger accepted |
| `proxy_ledger_send_failures_total` | Counter | -- | Usage reports that could not reach the ledger |
| `proxy_ledger_records_discarded_total` | Counter | -- | Usage records dropped because the buffer overflowed during a ledger outage |

#### Key Metrics to Alert On

The two most important operational metrics are `grpc_stream_connected` and `config_last_update_timestamp`. Alert on `grpc_stream_connected == 0` for more than 5 minutes: the dataplane keeps serving and stays Ready, but runs on its last config and sees no route, endpoint or certificate change until the stream is back. If `config_last_update_timestamp` stops advancing, the compilation loop in the controller may have stalled (see Troubleshooting below).

With the AI gateway on, also alert on `proxy_ledger_connected{stream="keys"} == 0` and on a growing `proxy_ledger_pending_records`. A ledger outage does not fail requests (usage is buffered, then the oldest is dropped and counted in `proxy_ledger_records_discarded_total`), so the metrics are where it shows. Keys issued while the ledger is unreachable do not reach the data plane.

`proxy_tls_cert_expiry_seconds` is useful for certificate rotation monitoring. The dataplane hot-reloads TLS certs without restart -- the controller pushes new certs over the gRPC stream and the dataplane swaps them atomically via `ArcSwap`. But if the controller isn't sending updated certs, this metric will tell you how much time you have.

### Controller probes and metrics

At start the controller asks the API server which Gateway API and Portus kinds it serves. A kind whose CRD is not installed counts as listed and empty and is logged once (`… is not served (its CRD is not installed); treating it as empty until it is`). The leader rediscovers every 60 s; when such a CRD appears it hands over the Lease and restarts to watch it. A CRD served only at another version than the controller reads is an error (`… serves v1alpha3 but this controller needs v1alpha2 …`), and the controller stays not Ready until the matching CRD bundle is installed. A kind that is served but has not listed is named in a warning every 30 s, and after 5 minutes the leader fails `/healthz`.

The controller serves `/healthz`, `/readyz` and `/metrics` on port 8082 from the moment it starts, before leader election, and its Service exposes the port as `metrics`.

- **`/readyz`** is 200 on a standby (it watches nothing) and on the leader once every watched kind has listed and the first config has been compiled, so `helm install --wait` and the controller PodDisruptionBudget work with two replicas.
- **Leader label.** Every replica removes `portus-gateway.dev/controller-leader` from its own pod at start; the replica that wins the Lease sets it to `true`. The controller Service selects the label, so data planes and scrapes reach only the leader. A replica that has not renewed the Lease for 10 s (5 s before it expires) or finds it held by another exits, which drops its gRPC streams; the data planes reconnect to the new leader. The controller's Role may `patch` pods in its own namespace for this. The chart runs two replicas by default, so a new or rescheduled dataplane still gets its config when the leader's node is lost.
- **`/healthz`** is 503 when a compile cycle has run for 60 s (a stalled compile loop); the kubelet then restarts the pod.
- **`/metrics`** has per-kind reconcile counters and durations, minted-credential state and `portus_dataplanes_behind`: the data planes not running their Gateway's current config, because they are still catching up or because they refused it (`refused config` in the data plane's log, `refused config fingerprint` in the controller's).

The data plane refuses a config that fails critical validation (a listener or backend on port 0, a route with paths and no host; a duplicate route key is only logged, since Gateway API lets identical matches coexist and the oldest wins) or whose `schema_version` has another major. It keeps serving the last good config, counts the refusal in `proxy_watcher_errors_total{watcher="config_validation"}` and reports it to the controller. A different minor is logged and applied. The controller refuses a config stream from a data plane that sends no schema version or another major.

### Prometheus Operator

```yaml
monitoring:
  serviceMonitor:
    enabled: true
    labels:
      release: kube-prometheus-stack  # whatever your Prometheus selects on
  prometheusRule:
    enabled: true
```

`serviceMonitor` installs ServiceMonitors for the controller, the ledger (with `aiGateway.enabled`) and portus-idp (with `idp.enabled`), and a PodMonitor for the dataplane pods of every Gateway, in any namespace. `prometheusRule` installs these alerts:

| Alert | Fires when |
|-------|------------|
| `PortusDataplaneConfigStreamDown` | `grpc_stream_connected` is 0 for 5 min. The data plane keeps serving its last config; no changes reach it. |
| `PortusDataplaneConfigBehind` | `portus_dataplanes_behind` is above 0 for 10 min: a data plane is not running its Gateway's current config. |
| `PortusLedgerRecordsDropped` | `proxy_ledger_records_discarded_total` grew in the last 10 min. |
| `PortusIdpRefreshTokenReuse` | `portus_idp_refreshes_total{result="reused"}` grew in the last 10 min: a refresh token was used twice and its family revoked. |
| `PortusCertificateExpiringSoon` | A listener certificate (`proxy_tls_cert_expiry_seconds`) or a gRPC certificate (`portus_cert_expiry_timestamp_seconds`) expires within 7 days; the alert's value is the time left. |

Both need the `monitoring.coreos.com` CRDs in the cluster.

### Logs

Every binary (controller, dataplane, ledger, portus-idp) writes one JSON object per line to stderr when `LOG_FORMAT=json`, and plain text otherwise. The chart sets `logFormat: json` by default and passes it to every pod, the dataplanes included; `logFormat: text` switches back. Every line has `timestamp` (RFC 3339, UTC), `level`, `target` and `message`; dataplane lines may add `log.*` source fields. Levels come from `RUST_LOG`: `controller.logLevel` for the controller and portus-idp, `dataplane.logLevel` for the dataplanes and `aiGateway.ledger.logLevel` for the ledger.

### Tracing

With `dataplane.tracing.endpoint` set, every Gateway's pods export one OpenTelemetry span per forwarded request over OTLP/gRPC:

```yaml
dataplane:
  tracing:
    endpoint: http://otel-collector.observability:4317
    sampler: parentbased_traceidratio
    samplerArg: "0.1"
```

- **Propagation.** A valid W3C `traceparent` from the client is continued; otherwise the span starts a new trace. The backend always receives a `traceparent` naming the gateway's span as its parent, so its own spans nest under it. A client `tracestate` passes through with the trace it belongs to and is dropped when the span starts a new trace.
- **Sampling.** The standard samplers (`always_on`, `always_off`, `traceidratio`, and their `parentbased_` forms). The default, `parentbased_always_on`, follows the client's sampled flag and samples every new trace. An unsampled request still propagates its context with the flag cleared.
- **Span contents.** A `SERVER` span named after the method, with `http.request.method`, `url.path`, `url.scheme`, `server.address`, `client.address`, `user_agent.original`, `http.response.status_code`, `portus.backend.service` and `portus.backend.port`. A 5xx, or no response at all, marks it as an error. The resource carries `service.name=portus-dataplane`, `k8s.namespace.name` and `gateway.name`.
- **What is not traced.** Requests the gateway answers itself (redirects, auth refusals, rate limits, CORS preflights) have no span.
- **Export.** Spans are batched (up to 512, at least every 5 s) on a thread of their own. When the collector is down or the 8192-span queue is full, spans are dropped and the pod logs a warning; requests are never held up.

Standalone and hand-run pods read the same standard variables: `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`), `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_EXPORTER_OTLP_TIMEOUT`. `OTEL_SDK_DISABLED=true` or `OTEL_TRACES_EXPORTER=none` turn tracing off. The chart does not yet pass collector headers, so a collector that needs an auth header is reachable from standalone mode only.

## Troubleshooting

Every command below runs as is against a default install (release `portus` in namespace `portus`) with the README's Quick Start Gateway; `tests/docs/troubleshooting.sh` runs them all. Set these to your own release namespace and Gateway first:

```bash
NS=portus          # the chart's namespace
GW_NS=default      # your Gateway's namespace
GW=quickstart      # your Gateway's name
```

The commands read the chart's default JSON logs (`logFormat: json`) with `jq`; lines that are not JSON are skipped.

### Start here: the Gateway's conditions

Most problems show on the Gateway, its listeners or a route before anywhere else:

```bash
kubectl get gateway -n $GW_NS $GW -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
kubectl get gateway -n $GW_NS $GW -o jsonpath='{range .status.listeners[*]}{.name}: {range .conditions[*]}{.type}={.status} {.reason} {end}{"\n"}{end}'
kubectl get httproutes -n $GW_NS -o jsonpath='{range .items[*]}{.metadata.name}: {range .status.parents[*].conditions[*]}{.type}={.status} {.reason} {end}{"\n"}{end}'
```

| Condition | Meaning |
|---|---|
| Gateway `Accepted: False`, `InvalidParameters` | Its or its class's `parametersRef` does not resolve; the message says why ([Sizing](#sizing-and-exposing-each-gateway)). It keeps serving with its last settings. |
| Gateway `Programmed: False` | Its dataplanes are not running its current config yet, or a write of its Deployment, Service, PodDisruptionBudget or HPA failed (`Invalid`, with the API server's message), or its static address is not usable (`AddressNotUsable`, `AddressNotAssigned`). |
| Listener `Accepted: False`, `PortUnavailable` | The port is 8081 or 9090, which every dataplane keeps for health and metrics ([Reserved ports](#reserved-ports)). |
| Route `Accepted: False`, `NotAllowedByListeners` or `NoMatchingListenerHostname` | The route's namespace, kind or hostnames are not what a listener allows. |
| Route `ResolvedRefs: False`, `RefNotPermitted` or `BackendNotFound` | A cross-namespace backend without a ReferenceGrant, or a Service that does not exist. |

### Which controller replica leads

The controller runs `controller.replicas` pods (two by default). Only the leader reconciles and serves the config stream; it carries `portus-gateway.dev/controller-leader=true`, which the controller Service selects:

```bash
kubectl get pods -n $NS -l app.kubernetes.io/component=controller -L portus-gateway.dev/controller-leader
kubectl get endpointslices -n $NS -l app.kubernetes.io/component=controller
```

No pod marked `true` for longer than the 15 s Lease means no leader: read both pods' logs (below). The endpoint slice should list the leader's address only.

### Compile loop and controller errors

**Symptom**: route, endpoint or certificate changes do not reach the dataplanes; `config_last_update_timestamp` stops advancing.

The leader logs one line per compile (`compiled config v<N>: <routes> routes, ...`). A panic while compiling is caught: the controller logs `PANIC in compile_config`, counts it in `portus_controller_compile_panics_total` and keeps the last good config, so the next change retries. `/healthz` fails, and the kubelet restarts the pod, when a compile cycle has run for 60 s.

```bash
kubectl logs -n $NS -l app.kubernetes.io/component=controller,portus-gateway.dev/controller-leader=true --tail=500 \
  | jq -Rr 'fromjson? | select(.level == "ERROR" or .level == "WARN" or (.message | test("compiled config|PANIC"))) | "\(.timestamp) \(.level) \(.message)"'
kubectl get --raw "/api/v1/namespaces/$NS/services/portus-portus-gateway-controller:metrics/proxy/metrics" \
  | awk '/^portus_(controller_compile_panics_total|dataplanes_behind|cert_expiry_timestamp_seconds)/'
```

The Service name is `<release>-portus-gateway-controller`. A non-zero `portus_dataplanes_behind` for minutes means dataplanes are not running their Gateway's current config: they are still catching up, or they refused it (below). A warning naming a kind every 30 s means that kind has not listed; after 5 minutes the leader fails `/healthz` (see [Controller probes and metrics](#controller-probes-and-metrics)).

### Dataplane not getting its config

**Symptom**: `grpc_stream_connected` is 0 or flapping; dataplane logs show `config stream error` or `refused this data plane`.

A dataplane keeps serving its last config, Ready, while its stream is down, so this shows in metrics and logs, not in traffic. It reconnects on its own (backoff capped at 2 s).

```bash
kubectl get pods -n $GW_NS -l gateway.portus.dev/name=$GW -o wide
kubectl logs -n $GW_NS -l gateway.portus.dev/name=$GW --tail=500 \
  | jq -Rr 'fromjson? | select(.message | test("config stream|refused|validation|applying config")) | "\(.timestamp) \(.level) \(.message)"'
POD=$(kubectl get pods -n $GW_NS -l gateway.portus.dev/name=$GW -o jsonpath='{.items[0].metadata.name}')
kubectl get --raw "/api/v1/namespaces/$GW_NS/pods/$POD:9090/proxy/metrics" \
  | awk '/^(grpc_stream_connected|config_last_update_timestamp|proxy_watcher_errors_total|portus_cert_expiry_timestamp_seconds)/'
```

- `refused this data plane` (`PermissionDenied` or `Unauthenticated`): the certificate does not name this Gateway or is not from the chart CA. The controller re-issues it into the Gateway's namespace; with your own `grpcTls.secretName`, check it has `ca.key` ([mTLS](#mtls-on-the-config-stream)).
- `proxy_watcher_errors_total{watcher="config_validation"}` growing: the dataplane refused a config (failed validation, or another schema major) and kept the last good one; the controller logs `refused config fingerprint`.
- Persistent `config stream error`: the controller Service has no endpoint (no leader, above), or a NetworkPolicy blocks the controller's gRPC port (`controller.grpcPort`, default 50051) between the Gateway's namespace and `$NS`. Many dataplanes behind one SNAT address can hit `grpcTls.maxHandshakesPerAddress`.

### Dataplane exits on startup

**Symptom**: a dataplane pod in CrashLoopBackOff whose log ends in `timed out waiting for first config after 60s`.

A new pod has no cached config and waits 60 s for the controller. Check the leader and its Service endpoint (above), and that the dataplane's client certificate Secret exists in the Gateway's namespace:

```bash
kubectl get deployments,secrets -n $GW_NS -l gateway.portus.dev/name=$GW
```

The dataplane dials `dataplane.controllerUrl`, or `<release>-portus-gateway-controller.<namespace>:<controller.grpcPort>` when that is empty.

### A route answers 401 or 500 to every request

An auth policy that does not resolve keeps its route closed rather than open: a BasicAuthPolicy or APIKeyAuthPolicy whose Secret is missing or not granted answers 401, an invalid JWTAuthPolicy 401, an ExtAuthPolicy that is invalid or whose Service is not granted 500. List the ones not in effect:

```bash
kubectl get basicauthpolicies,apikeyauthpolicies,jwtauthpolicies,extauthpolicies -A -o json \
  | jq -r '.items[] | . as $p | .status.ancestors[]?.conditions[]? | select(.status == "False") | "\($p.kind) \($p.metadata.namespace)/\($p.metadata.name): \(.type) \(.reason) \(.message)"'
```

A JWT route also refuses every token while its issuer's keys cannot be fetched (`ResolvedRefs: False`, `JWKSUnavailable`); the controller's log has the URL and the error. An AIRoute without `auth` is not served at all (`Accepted: False`, `AuthRequired`).

### TLS certificate not loading

**Symptom**: HTTPS requests fail with TLS errors, or get a self-signed certificate.

The listener's `ResolvedRefs` (above) says whether its certificate Secret resolved: missing, malformed (not PEM, or the key does not match), or in another namespace without a ReferenceGrant. The dataplane's `proxy_tls_cert_expiry_seconds` is the served certificate's expiry:

```bash
kubectl get --raw "/api/v1/namespaces/$GW_NS/pods/$POD:9090/proxy/metrics" | awk '/^proxy_tls_cert_expiry_seconds/'
```

### Routes missing from the compiled config

If a route is `Accepted` but its traffic gets 404, check the Gateway and route objects exist and the route's hostnames and `parentRefs` (with `sectionName` or `port`) match a listener. Deletions are evicted from the controller's store as the watch reports them; a prune every 120 s is the safety net.

```bash
kubectl get gateways,httproutes,grpcroutes -A
```

## Running Conformance Tests

Conformance tests live in `tests/conformance/` and use the official Gateway API conformance test suite. They run **inside the cluster**: Gateway addresses are per-Gateway Service ClusterIPs that only pods can reach, so the Go suite is compiled into an image (`deploy/conformance/Dockerfile.runner`) and run as a Job with cluster-admin.

```bash
make conformance-image            # build + import the runner image
make conformance-run              # HTTP, GRPC, TLS, TCP and UDP profiles; ~7 min
make conformance-run CONFORMANCE_RUN='TestConformance/HTTPRouteSimpleSameNamespace$$'
```

The report is extracted to `tests/conformance/conformance-report.yaml` and the full log to `/tmp/conformance-incluster-<cluster>.txt` (`CONFORMANCE_LOG`). `make conformance-run` waits for a previous run's namespaces to be gone first; never run two suites against one cluster at once.

