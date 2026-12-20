# Upgrading from 0.9.0 to 0.10.0

0.10.0 closes everything 0.9.0 left open by default: an AIRoute must say how it authenticates,
JWTs must name an audience, an empty tool allow-list grants no tools, and the config stream and
ledger always run over mTLS under a new CA. Some of it can't be set before the upgrade, because
the 0.9.0 CRDs drop the new fields, so the upgrade runs with the controller stopped while those
objects change. Data planes keep serving their last config meanwhile.

`tests/upgrade/0.9.0-to-0.10.0.sh` runs the two bash blocks below as written, from 0.9.0 on GHCR,
while it asks six routes twice a second: routes behind API keys and a JWTAuthPolicy must never
answer 200 without credentials, and it counts what a route with no policy and an API key answer.

The commands assume release `portus` in namespace `portus`, `jq`, and:

```bash
CHART=oci://ghcr.io/portus-gateway/charts/portus-gateway
VERSION=0.10.0
```

Every change is listed with its reason in the CHANGELOG's 0.10.0 `### Migration` section. This
page is the order to make them in.

## Before the upgrade, on 0.9.0

1. **Your values file.** Write the values you installed with to `my-values.yaml`
   (`helm get values portus -n portus -o yaml` shows them) and delete `aiGateway.jwt.issuers` and
   `grpcTls.enabled` from it. Upgrade with `-f my-values.yaml`, never `--reuse-values`: 0.9.0's
   stored values lack the new `monitoring` block, and the chart fails to render without it.
2. **Your own gRPC Secret** (`grpcTls.secretName` set): add `ca.key`, the key of the CA in
   `ca.crt`. Without it no dataplane certificate is issued and every config stream stays down.
   The generated Secret needs nothing: the chart sees `ca.key` missing and makes a new CA.
3. **AIRoutes meant to be closed**: give each `auth.apiKeys` or `auth.jwt` now (0.9.0 accepts
   both). An AIRoute with no `auth` is refused by 0.10.0. Routes meant to stay open get
   `auth: {none: {}}` during the upgrade, below: the 0.9.0 CRD drops `none`.
4. **JWT audiences**: run the first command of the block below. Add `audiences` to each
   JWTAuthPolicy and RequestFilter it lists, and `audience` to each AIRoute `auth.jwt`. 0.9.0
   accepts the fields; 0.10.0 refuses every token on an object without one (the route is closed,
   not open).
5. **Agents** (portus-idp): an Agent without `spec.tools` gets tokens that may call no tool on
   0.10.0. The block gives every such Agent `["*"]`, which 0.9.0 already reads as any tool.
   Narrow them later.
6. **AIUsagePolicy** `onLedgerUnavailable` defaults to `Closed`. The block lists policies that
   don't set it; set `Open` on those that should serve through a ledger outage.
7. **Auth policies not in effect** (missing Secret or ReferenceGrant, invalid spec) close their
   route on 0.10.0. The block lists them: fix each or delete it.
8. **Listeners with equal hostnames** on one port and protocol (two without a hostname
   included) are all refused on 0.10.0 (`HostnameConflict`), where 0.9.0 served them. The Gateway
   API CRDs refuse such a Gateway on create and update, so only one stored before that validation
   can have them. The block lists each such group: give the listeners distinct hostnames or ports,
   or merge them.
9. **Also check**, from the CHANGELOG: Gateways that set load balancer annotations through
   `spec.infrastructure.annotations`, GatewayClass `parametersRef`s, MCP clients that send
   JSON-RPC batches (refused with 400), and alerts that read a 200 with `-32002` as a tool refusal
   (now a 403).

<!-- upgrade-0.10:before -->
```bash
# JWTs without an audience: each needs one before the upgrade.
kubectl get jwtauthpolicies,requestfilters -A -o json | jq -r '.items[] | select(.spec.jwt != null) | select(any(.spec.jwt.providers[]; (.audiences // []) == [])) | "\(.kind) \(.metadata.namespace)/\(.metadata.name)"'
kubectl get airoutes -A -o json | jq -r '.items[] | select(.spec.auth.jwt != null and (.spec.auth.jwt.audience // "") == "") | "AIRoute \(.metadata.namespace)/\(.metadata.name)"'
# Agents without tools get ["*"], what 0.9.0 granted them.
kubectl get agents -A -o json | jq -r '.items[] | select((.spec.tools // []) == []) | "\(.metadata.namespace) \(.metadata.name)"' \
  | while read -r ns name; do kubectl patch agent -n "$ns" "$name" --type merge -p '{"spec":{"tools":["*"]}}'; done
# AIUsagePolicies that will default to Closed.
kubectl get aiusagepolicies -A -o json | jq -r '.items[] | select(.spec.onLedgerUnavailable == null) | "AIUsagePolicy \(.metadata.namespace)/\(.metadata.name)"'
# Listeners of one Gateway with equal hostnames on one port and protocol: all of them are refused on 0.10.0.
kubectl get gateways -A -o json | jq -r '.items[] | . as $g | [.spec.listeners[] | {k: "\(.port)/\(.protocol)/\(.hostname // "(no hostname)")", n: .name}] | group_by(.k)[] | select(length > 1) | "Gateway \($g.metadata.namespace)/\($g.metadata.name) \(.[0].k): \(map(.n) | join(", "))"'
# Auth policies not in effect: each closes its route on 0.10.0.
kubectl get basicauthpolicies,apikeyauthpolicies,jwtauthpolicies,extauthpolicies -A -o json | jq -r '.items[] | select(any(.status.ancestors[]?.conditions[]?; .type=="Accepted" and .status=="False" and .reason!="Conflicted")) | "\(.kind) \(.metadata.namespace)/\(.metadata.name)"'
```

## The upgrade

**A Gateway can stop answering for part of it.** A 0.9.0 data plane goes unready once it has
lost its controller and its last config message is over 120 s old, and it can never reconnect to
the 0.10.0 controller (new CA). Where nothing has sent a Gateway config in the last 120 s, its
data planes go unready within seconds of step 2, and its Service has no ready endpoint until its
first 0.10.0 data plane is ready. Run steps 2 to 6 in one go. Data planes keep their routes and
auth throughout: nothing that was closed opens.

The order, and why:

1. **The ledger stops first**, with the controller still running, so the data planes stay ready.
   0.9.0 data planes keep their last copy of the API keys without it (budgets follow
   `onLedgerUnavailable`, 0.9.0's default `Open`). The 0.9.0 ledger takes about 40 s to stop; done
   here, that wait is not in step 6, where the 0.10.0 ledger then starts at once, before any
   0.10.0 data plane asks it for keys. Otherwise the first 0.10.0 data planes come up while the
   old ledger is still stopping and refuse every API key (401) until the new one answers.
2. **The controller stops**, so nothing recompiles while AIProviders and AIRoutes change.
3. **AIProvider CRD, then AIRoute CRD**, and each AIProvider gets `spec.type` (0.9.0's
   `spec.kind`) before the controller is back. Step 4 gives `auth: {none: {}}` to every AIRoute
   still without `auth`, which keeps it open as it was on 0.9.0: remove from
   `airoutes-without-auth.txt` any route that should not be open, and it is refused after the
   upgrade (`Accepted: False`, reason `AuthRequired`) until it gets `auth`.
4. **One `helm upgrade`.** On its first start the ledger rewrites every stored key whose
   `allowed_tools` is empty to `["*"]`, so keys made on 0.9.0 keep calling every tool. The
   controller then rolls every Gateway's data planes; cross-namespace budgets work again once
   they are 0.10.0 (they need the controller's grant).

Skip step 1 if `aiGateway.enabled` is false.

<!-- upgrade-0.10:upgrade -->
```bash
# 1. Stop the ledger. Data planes keep serving, with their last copy of the API keys.
kubectl scale deployment -n portus -l app.kubernetes.io/component=ledger --replicas=0
kubectl wait pod -n portus -l app.kubernetes.io/component=ledger --for=delete --timeout=2m
# 2. Stop the controller. From here until their 0.10.0 replacements are ready, Gateways may refuse connections.
kubectl scale deployment -n portus -l app.kubernetes.io/component=controller --replicas=0
kubectl wait pod -n portus -l app.kubernetes.io/component=controller --for=delete --timeout=2m
# 3. Record each AIProvider's kind (the new CRD hides it) and the AIRoutes without auth, then apply the new CRDs.
kubectl get aiproviders -A -o jsonpath='{range .items[*]}{.metadata.namespace} {.metadata.name} {.spec.kind}{"\n"}{end}' > provider-types.txt
kubectl get airoutes -A -o json | jq -r '.items[] | select((.spec.auth // {}) | (has("apiKeys") or has("jwt")) | not) | "\(.metadata.namespace)/\(.metadata.name)"' > airoutes-without-auth.txt
for crd in aiprovider airoute; do
  helm template portus $CHART --version $VERSION --show-only templates/crds/$crd.yaml | kubectl apply --server-side --force-conflicts -f -
done
# 4. spec.type on every AIProvider; auth: {none: {}} on every AIRoute listed.
while read -r ns name type; do
  kubectl patch aiprovider -n "$ns" "$name" --type merge -p "{\"spec\":{\"type\":\"$type\"}}"
done < provider-types.txt
while IFS=/ read -r ns name; do
  kubectl patch airoute -n "$ns" "$name" --type merge -p '{"spec":{"auth":{"none":{}}}}'
done < airoutes-without-auth.txt
# 5. Upgrade with your values file: the ledger, the controller, the storage migration; the controller rolls the data planes.
helm upgrade portus $CHART --version $VERSION -n portus -f my-values.yaml --wait --timeout 10m
# 6. The storage migration Job completed (1/1).
kubectl get job -n portus -l app.kubernetes.io/component=migrate-storage
```

## After the upgrade

- Create keys meant for MCP with `"allowed_tools": ["*"]` or a list: a key created with none can
  call no tool.
- Update the sources that re-apply your objects (Git, Helm values): AIProviders with `spec.type`,
  AIRoutes with `auth`, JWTs with audiences.

## Going back to 0.9.0

Not covered by the upgrade test. Before going back, give every key created on 0.10.0 without
`allowed_tools` a list: 0.9.0 reads an empty list as any tool. The 0.9.0 CRDs drop
`AIProvider.spec.type` and `AIRoute.spec.auth.none`: re-apply each AIProvider with `spec.kind`,
and an AIRoute with `auth: {none: {}}` is open again on 0.9.0, as it was before.
