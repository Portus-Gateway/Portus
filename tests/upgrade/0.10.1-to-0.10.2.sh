#!/usr/bin/env bash
# The upgrade from the published 0.10.1 to this checkout, on a new k3d
# cluster: an empty allowed_models meant any model before 0.10.2 and means
# none from then on, so the ledger's first 0.10.2 start rewrites stored empty
# lists to ["*"]. A probe sends an LLM request with a key created on 0.10.1
# without allowed_models twice a second through the upgrade, and prints how
# long it was refused while old and new components ran side by side. Then it
# checks the rewrite, the refusal of a key issued empty on 0.10.2, prefixes,
# and that the ledger refuses an entry that can never match.
#
#   PORTUS_TAG=<tag of portus-gateway/{controller,dataplane,ledger} built from this checkout> \
#     tests/upgrade/0.10.1-to-0.10.2.sh
#
# KEEP=1 leaves the cluster running.
set -euo pipefail
cd "$(dirname "$0")"
CLUSTER=${CLUSTER:-portus-upgrade-0102}
NS=portus
T=upgrade-test
REPO=$(cd ../.. && pwd)
TAG=${PORTUS_TAG:?set PORTUS_TAG to the tag of the images built from this checkout}
for c in controller dataplane ledger; do
  docker image inspect "portus-gateway/$c:$TAG" >/dev/null 2>&1 || { echo "FAIL: no image portus-gateway/$c:$TAG; build it first"; exit 1; }
done
if k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
  echo "FAIL: a cluster $CLUSTER exists already. Delete it first: k3d cluster delete $CLUSTER"
  exit 1
fi
WORK=$(mktemp -d)
export KUBECONFIG=$WORK/kubeconfig KUBECACHEDIR=$WORK/kube-cache
created=0
probe=
k="kubectl --request-timeout=30s"
cleanup() {
  local status=$?
  [[ -z $probe ]] || kill "$probe" 2>/dev/null || true
  if ((created)); then
    if ((status != 0)); then
      echo; echo "== diagnostics"
      $k get pods -A -o wide || true
      $k logs -n $NS -l app.kubernetes.io/component=ledger --tail=40 || true
    fi
    if [[ ${KEEP:-} == 1 ]]; then
      echo "KEEP=1: cluster $CLUSTER left running (KUBECONFIG=\$(k3d kubeconfig write $CLUSTER))"
    else
      timeout 120 k3d cluster delete "$CLUSTER" >/dev/null || echo "WARN: deleting $CLUSTER failed: k3d cluster delete $CLUSTER"
    fi
  fi
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }
step() { echo; echo "== $*"; }
retry() { local n=$1 i; shift; for ((i = 1; i <= n; i++)); do "$@" && return; sleep 2; done; return 1; }

step "0.10.1 on a new cluster"
created=1
k3d cluster create "$CLUSTER" --image rancher/k3s:v1.36.4-k3s1 --k3s-arg "--disable=traefik@server:0" \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false --wait --timeout 180s >/dev/null
k3d kubeconfig get "$CLUSTER" >"$KUBECONFIG"
curl -fsSL --max-time 60 -o "$WORK/gateway-api.yaml" https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
$k apply --server-side -f "$WORK/gateway-api.yaml" >/dev/null
timeout 300 k3d image import -c "$CLUSTER" "portus-gateway/controller:$TAG" "portus-gateway/dataplane:$TAG" "portus-gateway/ledger:$TAG" >"$WORK/import.log" 2>&1 \
  || { cat "$WORK/import.log"; fail "k3d image import"; }
cat >"$WORK/values.yaml" <<EOF
aiGateway: {enabled: true}
dataplane: {service: {type: ClusterIP}}
EOF
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.10.1 -n $NS --create-namespace -f "$WORK/values.yaml" --wait --timeout 5m >/dev/null
helm list -n $NS -o json | jq -r '.[] | "\(.name) \(.chart) \(.app_version)"'

$k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: $T}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: edge, namespace: $T}
spec:
  gatewayClassName: portus-gateway
  listeners: [{name: http, protocol: HTTP, port: 80}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: echo, namespace: $T}
spec:
  replicas: 1
  selector: {matchLabels: {app: echo}}
  template:
    metadata: {labels: {app: echo}}
    spec: {containers: [{name: whoami, image: "traefik/whoami:v1.10.3", ports: [{containerPort: 80}]}]}
---
apiVersion: v1
kind: Service
metadata: {name: echo, namespace: $T}
spec: {selector: {app: echo}, ports: [{port: 80}]}
---
apiVersion: v1
kind: Secret
metadata: {name: echo-key, namespace: $T}
stringData: {api-key: not-a-real-key}
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIProvider
metadata: {name: echo, namespace: $T}
spec: {type: openai-compatible, url: "http://echo.$T.svc", credential: {secretRef: {name: echo-key}}}
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIRoute
metadata: {name: llm, namespace: $T}
spec:
  parentRefs: [{name: edge}]
  hostnames: [llm.upgrade.test]
  auth: {apiKeys: {}}
  rules: [{providerRefs: [{name: echo}]}]
---
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: $T}
spec: {containers: [{name: curl, image: "curlimages/curl:8.11.1", command: [sleep, infinity]}]}
EOF
$k rollout status -n $T deploy/echo --timeout=180s >/dev/null
$k wait -n $T pod/client --for=condition=Ready --timeout=120s >/dev/null
$k wait -n $T gateway/edge --for=condition=Programmed --timeout=180s >/dev/null
GW=$($k get svc -n $T -l gateway.networking.k8s.io/gateway-name=edge -o jsonpath='{.items[0].spec.clusterIP}')
echo "Gateway edge at $GW"

# The ledger's REST API from the client pod, the admin token on curl's stdin.
# Prints the body, then the status on its own line.
ledger() {
  local method=$1 path=$2 body=${3:-}
  printf 'header = "Authorization: Bearer %s"\n' "$($k get secret -n $NS portus-portus-gateway-ledger-admin -o jsonpath='{.data.token}' | base64 -d)" \
    | $k exec -i -n $T client -- curl -s --max-time 10 -K - -X "$method" -H 'content-type: application/json' ${body:+-d "$body"} \
      -w '\n%{http_code}' "http://portus-portus-gateway-ledger.$NS:8083$path"
}
new_key() { ledger POST /v1/keys "$1" | sed '$d' | jq -r '.key // empty'; }
# An LLM request for model $2 with key $1 (on curl's stdin). Prints the
# status; with a third argument, the body first.
chat() {
  local out=(-o /dev/null)
  [[ -z ${3:-} ]] || out=()
  printf 'header = "x-api-key: %s"\n' "$1" \
    | $k exec -i -n $T client -- curl -s --max-time 10 -K - -H 'content-type: application/json' \
      -d "{\"model\":\"$2\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}" \
      "${out[@]}" -w '%{http_code}' --resolve "llm.upgrade.test:80:$GW" http://llm.upgrade.test/
}
ok() { [[ $(chat "$1" m) == 200 ]]; }

step "on 0.10.1: a key without allowed_models (any model on 0.10.1)"
old=$(new_key '{"tenant":"upgrade","name":"no-models","allowed_tools":["*"]}')
[[ -n $old ]] || fail "creating the key"
retry 30 ok "$old" || fail "the key was refused on 0.10.1: $(chat "$old" m body)"
echo "no-models key -> 200"

step "the probe: that key twice a second from the client pod"
printf 'header = "x-api-key: %s"\n' "$old" | $k exec -i -n $T client -- sh -c 'cat >/tmp/key'
$k exec -n $T client -- rm -f /tmp/probe-stop
kubectl exec -n $T client -- sh -c "i=0; while [ ! -f /tmp/probe-stop ] && [ \$i -lt 2400 ]; do
    s=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 -K /tmp/key -H 'content-type: application/json' -d '{\"model\":\"m\",\"messages\":[]}' --resolve llm.upgrade.test:80:$GW http://llm.upgrade.test/)
    echo \"\$(date +%s) \$s\"; i=\$((i + 1)); sleep 0.5; done" >"$WORK/probe.log" 2>&1 &
probe=$!
retry 10 test -s "$WORK/probe.log" || fail "the probe wrote nothing"
sleep 5

step "helm upgrade to this checkout"
cat >>"$WORK/values.yaml" <<EOF
controller: {image: {repository: portus-gateway/controller, tag: "$TAG", pullPolicy: Never}}
EOF
helm upgrade portus "$REPO/deploy/helm" -n $NS -f "$WORK/values.yaml" \
  --set dataplane.image.repository=portus-gateway/dataplane --set dataplane.image.tag="$TAG" --set dataplane.image.pullPolicy=Never \
  --set aiGateway.ledger.image.repository=portus-gateway/ledger --set aiGateway.ledger.image.tag="$TAG" --set aiGateway.ledger.image.pullPolicy=Never \
  --wait --timeout 5m >/dev/null
for d in $($k get deploy -n $NS -o name); do $k rollout status -n $NS "$d" --timeout=180s >/dev/null; done
for d in $($k get deploy -n $T -l gateway.portus.dev/name=edge -o name); do $k rollout status -n $T "$d" --timeout=180s >/dev/null; done
helm list -n $NS -o json | jq -r '.[] | "\(.name) \(.chart) \(.app_version)"'
sleep 20
$k exec -n $T client -- touch /tmp/probe-stop
wait "$probe" || true
probe=
total=$(wc -l <"$WORK/probe.log")
refused=$(awk '$2 != 200' "$WORK/probe.log" | wc -l)
window=$(awk '$2 != 200 { if (!f) f = $1; l = $1 } END { print f ? l - f + 1 : 0 }' "$WORK/probe.log")
echo "probe: $total requests, $refused not 200 ($(awk '$2 != 200 {print $2}' "$WORK/probe.log" | sort | uniq -c | tr '\n' ' ')), over ${window}s"
[[ $(tail -1 "$WORK/probe.log" | cut -d' ' -f2) == 200 ]] || fail "the no-models key is still refused after the upgrade"

step "on 0.10.2"
models=$(ledger GET /v1/keys | sed '$d' | jq -c '.[] | select(.name == "no-models") | .allowed_models')
[[ $models == '["*"]' ]] || fail "the key's allowed_models after the upgrade: $models"
echo "the 0.10.1 key now holds allowed_models $models"
fresh=$(new_key '{"tenant":"upgrade","name":"issued-empty"}')
out=$(chat "$fresh" m body)
[[ ${out: -3} == 403 && $out == *'allowed_models is empty (set [\"*\"] for any model)'* ]] || fail "a key issued empty on 0.10.2: $out"
echo "a key issued empty on 0.10.2 -> 403, naming the fix"
prefix=$(new_key '{"tenant":"upgrade","name":"prefix","allowed_models":["claude-*"]}')
[[ $(chat "$prefix" claude-opus-5) == 200 && $(chat "$prefix" gpt-5) == 403 ]] || fail "prefix key: claude-opus-5 $(chat "$prefix" claude-opus-5), gpt-5 $(chat "$prefix" gpt-5)"
echo "allowed_models [\"claude-*\"]: claude-opus-5 -> 200, gpt-5 -> 403"
bad=$(ledger POST /v1/keys '{"tenant":"upgrade","name":"bad","allowed_models":["claude-*-4"]}')
[[ $(tail -1 <<<"$bad") == 400 && $bad == *"can never match"* ]] || fail "an entry that can never match: $bad"
echo "allowed_models [\"claude-*-4\"] -> 400: $(sed '$d' <<<"$bad")"
echo; echo "PASS"
