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

The chart is published to GHCR as an OCI artifact with every release, and its images (`ghcr.io/portus-gateway/controller`, `ghcr.io/portus-gateway/dataplane`, `linux/amd64` and `linux/arm64`) are tagged with the same version, which the chart pins as its `appVersion`:

```bash
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.9.0 \
  --namespace portus --create-namespace
```

The chart creates:

- the controller **Deployment** (leader-elected singleton, `strategy: Recreate`) and its ClusterIP **Service** for the gRPC config stream;
- the **GatewayClass** `controller.gatewayClassName` (default `portus-gateway`);
- the **ServiceAccount**, **ClusterRole** and **ClusterRoleBinding** for the controller, plus a Role for its leader-election Lease;
- the mTLS **Secret** for the config stream (see below);
- Portus's own **CRDs** (`portus-gateway.dev`): the policies (TrafficPolicy, CircuitBreakerPolicy, ConnectionPolicy, BasicAuthPolicy, APIKeyAuthPolicy, JWTAuthPolicy, ExtAuthPolicy, IPAllowlistPolicy, RequestBodySizeLimitPolicy, HealthCheckPolicy), the AI gateway's AIProvider, AIRoute and AIUsagePolicy, RequestFilter, and the identity provider's IdentityProvider, OIDCClient and Agent. They are chart templates, so `helm upgrade` upgrades them, and they carry `helm.sh/resource-policy: keep`, so `helm uninstall` leaves them (deleting a CRD deletes every object of its kind). `crds.install: false` leaves them to you. See [Upgrading](#upgrading).

Dataplanes are not chart objects. For every accepted Gateway the controller provisions a dataplane **Deployment** (`dataplane.replicasPerGateway` pods), a **Service** (`dataplane.service.type`, one port per listener) and a **PodDisruptionBudget** in the Gateway's namespace, all owned by the Gateway and garbage-collected with it. The `dataplane.*` values are the template for those objects. Generated objects are named `portus-<gateway>-<uid prefix>`, labelled `gateway.portus.dev/name` / `gateway.portus.dev/namespace` and `gateway.networking.k8s.io/gateway-name`, and carry the Gateway's `spec.infrastructure.labels` / `.annotations`. A Gateway's dataplane pods carry `gateway.portus.dev/name: <gateway name>` and `gateway.portus.dev/namespace: <gateway namespace>`. These two labels are stable, so a Service or NetworkPolicy of your own can select a Gateway's pods by them (`deploy/examples/idp-sso/gateway.yaml` does). A name longer than 63 characters keeps its first 54 characters plus `-` and 8 hex characters of its SHA-256. Each dataplane receives only its Gateway's config over the gRPC stream and has no Kubernetes API access. The Gateway's `status.addresses` is the Service's address (the LoadBalancer ingress once assigned, the ClusterIP otherwise), published once the controller can reach a ready dataplane through it.

### Upgrading

`helm upgrade` upgrades the controller, the chart's objects and Portus's CRDs; the controller then rolls every Gateway's dataplane. Pass your values with `-f` on every upgrade rather than `--reuse-values`, which ignores new chart defaults.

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

The stream between controller and dataplanes carries the compiled routing config, the Gateways' TLS private keys and auth credentials, so it is encrypted and mutually authenticated by default (`grpcTls.enabled: true`):

- With `grpcTls.secretName` empty, the chart generates a CA and a certificate for the controller Service (SANs `<release>-portus-gateway-controller`, `.<namespace>`, `.<namespace>.svc`, `.<namespace>.svc.cluster.local`; ten years) into the Secret `<release>-portus-gateway-grpc-tls`, and keeps the existing material on every upgrade.
- To bring your own, set `grpcTls.secretName` to a Secret in the release namespace with `ca.crt`, `tls.crt` and `tls.key`. The certificate must be valid for the host the dataplanes dial: the controller Service name, or `dataplane.controllerUrl` when set. The dataplanes present the same certificate as their client identity, so it needs the `clientAuth` extended key usage as well as `serverAuth`.
- A pod can only mount Secrets from its own namespace, so the controller copies the three keys into a Gateway-owned Secret (named like the Deployment) in each Gateway's namespace and mounts that. Changing the source Secret re-provisions every Gateway; the controller itself reads its certificate at start, so restart it after rotating.
- `grpcTls.enabled: false` sends the stream in plaintext. Local development only.

### Cloud LoadBalancers

`dataplane.service.type` defaults to `LoadBalancer`, so every Gateway gets its own external address from the cloud provider. `dataplane.service.annotations` (rendered onto every generated Service) carries provider settings such as the load balancer type or scheme. Node security groups must allow every Gateway listener port from the VPC CIDR: ClusterIP traffic between nodes uses the node network, and a group that only allows the NodePort range shows up as intermittent 502s (same-node requests work, cross-node ones do not). The controller talks only to the Kubernetes API and needs no cloud IAM permissions; `serviceAccount.annotations` is there for clusters that require an identity on every pod.

### Helm values reference

| Value | Default | Description |
|-------|---------|-------------|
| `controller.image.repository` | `ghcr.io/portus-gateway/controller` | Controller image |
| `controller.image.tag` | `""` (the chart's `appVersion`) | Image tag |
| `controller.image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `controller.replicas` | `1` | Only the leader reconciles; extra replicas stand by. `strategy: Recreate` so an upgrade never leaves a new pod waiting on a Lease the old pod still holds |
| `controller.resources` | 100m / 256Mi requests, 512Mi memory limit | No CPU limit |
| `controller.grpcPort` | `50051` | Port the controller exposes for the config stream |
| `controller.logLevel` | `info` | `RUST_LOG` (`env_logger` syntax, e.g. `portus_controller=debug`) |
| `controller.gatewayClassName` | `portus-gateway` | GatewayClass the chart creates and the controller accepts |
| `controller.controllerName` | `github.com/Portus-Gateway/Portus` | `controllerName` on the GatewayClass |
| `controller.securityContext` / `.containerSecurityContext` | non-root UID 1000, read-only root, no capabilities | Pod and container security contexts |
| `dataplane.image.repository` | `ghcr.io/portus-gateway/dataplane` | Dataplane image the controller provisions |
| `dataplane.image.tag` | `""` (the chart's `appVersion`) | Image tag |
| `dataplane.image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `dataplane.replicasPerGateway` | `2` | Pods per Gateway; the PDB keeps one available |
| `dataplane.resources` | 250m / 256Mi requests, 512Mi memory limit | No CPU limit |
| `dataplane.threads` | `""` | Proxy worker threads per pod (`DATAPLANE_THREADS`); empty sizes from the cgroup CPU limit if one is set, else the node's CPU count |
| `dataplane.logLevel` | `info` | `RUST_LOG` |
| `dataplane.accessLog` | `false` | One line per request on the `portus_dataplane::access` target (`PORTUS_ACCESS_LOG`) |
| `dataplane.tracing.endpoint` | `""` | OTLP/gRPC collector for request spans (`http://` or `https://`); empty turns tracing off. See [Tracing](#tracing) |
| `dataplane.tracing.sampler` / `.samplerArg` | `""` / `""` | `OTEL_TRACES_SAMPLER` and its ratio; empty is `parentbased_always_on` |
| `dataplane.controllerUrl` | `""` | `host:port` the dataplanes dial; empty means the controller Service (`<release>-portus-gateway-controller.<namespace>:<grpcPort>`) |
| `dataplane.service.type` | `LoadBalancer` | Type of every per-Gateway Service; `ClusterIP` on k3d and for in-cluster clients |
| `dataplane.service.annotations` | `{}` | Annotations on every per-Gateway Service |
| `grpcTls.enabled` | `true` | mTLS on the config stream |
| `grpcTls.secretName` | `""` | Your own Secret (`ca.crt`, `tls.crt`, `tls.key`); empty generates one |
| `crds.install` | `true` | Install and upgrade Portus's CRDs with the chart (kept on uninstall); `false` leaves them to you |
| `serviceAccount.create` / `.name` / `.annotations` | `true` / `""` / `{}` | Controller ServiceAccount |
| `nameOverride` / `fullnameOverride` | `""` | Resource naming |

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

Both images build from `rust:1.98-alpine` with musl into a `FROM scratch` final stage: no shell, no libc, just the binary, running as UID 1000. `deploy/docker/Dockerfile.controller` and `Dockerfile.dataplane` are the release builds; the `.dev` variants build the debug profile for fast iteration. BuildKit cache mounts keep the cargo registry and target directory between builds.

```bash
make build                # both release images, tagged portus-gateway/{controller,dataplane}:dev
docker buildx build --platform linux/amd64 -t my-registry/portus-controller:x -f deploy/docker/Dockerfile.controller .
```

Cross-architecture builds go through QEMU and are slow (the release workflow avoids this by building each architecture on a native runner). To run your own images, override `controller.image.*` and `dataplane.image.*`.

### Releasing

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`: native `linux/amd64` and `linux/arm64` image builds pushed by digest and joined into one manifest list (`X.Y.Z` and `latest`), the chart pushed to `oci://ghcr.io/portus-gateway/charts/portus-gateway`, and a GitHub release with the install commands. The workflow refuses a tag whose version differs from the chart's `version` and `appVersion` in `deploy/helm/Chart.yaml`.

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
docker build -t portus-gateway/controller:$TAG -f deploy/docker/Dockerfile.controller .
docker build -t portus-gateway/dataplane:$TAG -f deploy/docker/Dockerfile.dataplane .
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

The dataplane template the provisioner uses comes from `PORTUS_DATAPLANE_*` variables plus `PORTUS_CONTROLLER_ADDR`, `PORTUS_GRPC_TLS_SECRET` and `PORTUS_NAMESPACE` (downward API), all rendered by the chart from the `dataplane.*` and `grpcTls.*` values; they are not meant to be set by hand.

The controller hardcodes the gRPC listen address to `[::]:50051`. This is not configurable via environment variable -- change `controller.grpcPort` in the Helm values if you need a different port (though you'd also need to update the Dockerfile `EXPOSE` directive and the source).

### Dataplane

| Variable | Default | Description |
|----------|---------|-------------|
| `RUST_LOG` | `info` | Log level. |
| `CONTROLLER_ADDR` | `portus-controller:50051` | gRPC address of the controller. The Helm chart auto-generates this from the controller Service name and port. |
| `L4_IDLE_TIMEOUT_SECS` | `3600` | Idle timeout for L4 sessions (SNI mux passthrough/terminate, TCPRoute). A session is closed only when neither direction has carried bytes for this long, so long-lived protocols such as MQTT stay up as long as they exchange keepalives. |
| `UDP_IDLE_TIMEOUT_SECS` | `60` | Idle timeout for UDPRoute client sessions (one per client source address per listener port). A client that stays quiet this long gets a fresh backend choice on its next datagram. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | OTLP/gRPC collector; set turns tracing on. The other standard `OTEL_*` variables apply too: see [Tracing](#tracing). |
| `PORTUS_DRAIN_SECONDS` | `25` | Rama stack: how long a pod keeps serving requests already in flight after SIGTERM. The provisioner sets the pod's `terminationGracePeriodSeconds` to 30, so raise both together. |

## Health Checks

The dataplane exposes health and readiness endpoints on port 8081:

- **`/healthz`** -- always returns 200. The process is alive.
- **`/readyz`** -- returns 200 if the dataplane has received at least one config from the controller AND either the gRPC stream is connected or the last config was received within the last 120 seconds (stale grace period). Returns 503 otherwise.

The readiness probe has a 120-second grace period for gRPC disconnects. This means a brief controller restart or network blip won't cause the dataplane to go unready and stop receiving traffic -- it will keep serving with its last known config. If the stream stays down for more than 2 minutes, the pod goes unready.

On SIGTERM (a rollout, a scale-down, a node drain) a Rama-stack pod stops accepting connections, reports 503 on `/readyz` so the Service stops sending it new ones, lets idle keep-alive connections close and requests in flight finish, and exits 0 once they have, or 1 after `PORTUS_DRAIN_SECONDS`. Rollouts therefore lose no requests that had already reached the pod.

On cold start, the dataplane waits up to 60 seconds for the first config from the controller. If no config arrives within that deadline, the process exits with an error. This prevents the dataplane from starting with an empty route table.

## Monitoring

### Prometheus Metrics

The dataplane exposes Prometheus metrics on port 9090 (configurable via `dataplane.metricsPort`). The dataplane pods are annotated with `prometheus.io/scrape: "true"` and `prometheus.io/port` for automatic discovery.

#### Available Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `proxy_requests_total` | Counter | `host`, `status`, `protocol` | Total proxied requests |
| `proxy_request_duration_seconds` | Histogram | `host`, `protocol` | Request latency. Buckets: 1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 5s, 30s |
| `proxy_routes_loaded` | Gauge | -- | Number of routes in the current route map |
| `proxy_endpoints_loaded` | Gauge | `service` | Number of endpoints per backend service |
| `proxy_watcher_errors_total` | Counter | `watcher` | Config-path errors: `grpc_config_stream` (stream dropped), `config_validation` (config applied despite a failed validation check) |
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

The two most important operational metrics are `grpc_stream_connected` and `config_last_update_timestamp`. If `grpc_stream_connected` drops to 0 and stays there, the dataplane is running on stale config. If `config_last_update_timestamp` stops advancing, the compilation loop in the controller may have stalled (see Troubleshooting below).

With the AI gateway on, also alert on `proxy_ledger_connected{stream="keys"} == 0` and on a growing `proxy_ledger_pending_records`. A ledger outage does not fail requests (usage is buffered, then the oldest is dropped and counted in `proxy_ledger_records_discarded_total`), so the metrics are where it shows. Keys issued while the ledger is unreachable do not reach the data plane.

`proxy_tls_cert_expiry_seconds` is useful for certificate rotation monitoring. The dataplane hot-reloads TLS certs without restart -- the controller pushes new certs over the gRPC stream and the dataplane swaps them atomically via `ArcSwap`. But if the controller isn't sending updated certs, this metric will tell you how much time you have.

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

### Compilation Loop Stalled

**Symptom**: `config_last_update_timestamp` stops advancing. Routes created or modified in Kubernetes don't take effect.

**What to check**: Look at the controller logs for `PANIC` or `BUG` messages. The compilation loop runs on a dedicated thread with its own tokio runtime. If it panics, the controller logs `BUG: compilation_loop exited -- no more configs will be sent to data planes`. The controller process stays alive (reconcilers still run), but no new compiled config is produced.

```bash
kubectl logs -n portus deploy/portus-controller | grep -E 'PANIC|BUG|compilation_loop'
```

If you see the BUG message, the controller needs a restart. File a bug with the preceding panic backtrace.

### gRPC Stream Disconnects

**Symptom**: `grpc_stream_connected` flapping between 0 and 1, or stuck at 0. Dataplane logs show stream errors.

**What to check**: The dataplane reconnects automatically with backoff, so brief disconnects during controller restarts are normal. Persistent disconnects usually mean the controller Service is unreachable or the controller pod is crash-looping.

```bash
kubectl logs -n portus -l app.kubernetes.io/component=dataplane --tail=50 | grep -i stream
kubectl get pods -n portus -l app.kubernetes.io/component=controller
```

The gRPC connection uses HTTP/2 keepalives (15s interval, 60s timeout) and adaptive flow control. If you're seeing disconnects across a service mesh or network policy boundary, make sure port 50051 TCP is allowed between dataplane and controller pods.

### TLS Certificate Not Loading

**Symptom**: HTTPS requests fail with TLS errors. The dataplane starts with a self-signed bootstrap cert instead of the real one.

**What to check**: Look for `tls_updated` in the dataplane's applied config logs. When the controller pushes a config that includes TLS certificate data, the dataplane logs whether it applied the cert successfully.

```bash
kubectl logs -n portus -l app.kubernetes.io/component=dataplane --tail=100 | grep -i tls
```

Common causes:
- The TLS Secret referenced by the Gateway listener doesn't exist or is in a different namespace without a ReferenceGrant.
- The Secret data is malformed (not valid PEM, or the cert and key don't match).
- The controller doesn't have permission to read Secrets (check the ClusterRole).

### Routes Not Compiling

**Symptom**: HTTPRoutes or GRPCRoutes exist in Kubernetes but traffic returns 404 or doesn't route as expected.

**What to check**: The controller logs the compiled config summary each time it recompiles. Look for the route count:

```bash
kubectl logs -n portus deploy/portus-controller | grep -i 'compiled'
```

If the route count is 0 or lower than expected:
- Check that the route's `parentRefs` reference a Gateway with the correct `gatewayClassName` (`portus-gateway` by default).
- Check that the Gateway's listeners match the route's hostnames and ports.
- Check the route's status conditions for `Accepted` and `ResolvedRefs`.
- If using cross-namespace references, ensure a ReferenceGrant exists in the target namespace.

Deletions are evicted from the ConfigStore as the watch reports them; a pruning task (every 120 seconds) is the safety net. If you see routes disappearing, check whether the underlying Kubernetes resources actually exist:

```bash
kubectl get httproutes -A
kubectl get gateways -A
```

### Dataplane Exits on Startup

**Symptom**: Dataplane pod is in CrashLoopBackOff. Logs show `timed out waiting for first config after 60s`.

**Cause**: The dataplane waits 60 seconds for the first config from the controller on startup. If the controller is not reachable, the dataplane exits.

**What to check**:
- Is the controller pod running? `kubectl get pods -n portus`
- Can the dataplane resolve the controller Service? The default address is `<release>-controller:50051`.
- Is there a NetworkPolicy blocking port 50051 between the components?

## Running Conformance Tests

Conformance tests live in `tests/conformance/` and use the official Gateway API conformance test suite. They run **inside the cluster**: Gateway addresses are per-Gateway Service ClusterIPs that only pods can reach, so the Go suite is compiled into an image (`deploy/conformance/Dockerfile.runner`) and run as a Job with cluster-admin.

```bash
make conformance-image            # build + import the runner image
make conformance-run              # HTTP, GRPC, TLS, TCP and UDP profiles; ~7 min
make conformance-run CONFORMANCE_RUN='TestConformance/HTTPRouteSimpleSameNamespace$$'
```

The report is extracted to `tests/conformance/conformance-report.yaml` and the full log to `/tmp/conformance-incluster.txt`. `make conformance-run` waits for a previous run's namespaces to be gone first; never run two suites against one cluster at once.

