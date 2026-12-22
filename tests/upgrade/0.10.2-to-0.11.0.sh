#!/usr/bin/env bash
# The upgrade from the published 0.10.2 to this checkout, on a new k3d
# cluster, with the MCP reference server ("everything", which answers over
# SSE) behind three AIRoutes: one with API keys, one with JWTs from an issuer
# served in the cluster, one with API keys in front of a federation. Usage
# rows written on 0.10.2 must survive the ledger's new columns. On this
# checkout it checks:
#   - tools/list shows a caller limited to some tools only those, for a key,
#     a user's JWT, an agent's delegated JWT (its agent_tools cap the user's
#     grant) and a federation; a key allowed any tool sees every tool;
#   - a delegated call's usage row names the issuer and every agent that
#     acted, outermost first; a key's row names neither;
#   - the rows from 0.10.2 are still exported.
#
#   PORTUS_TAG=<tag of portus-gateway/{controller,dataplane,ledger} built from this checkout> \
#     tests/upgrade/0.10.2-to-0.11.0.sh
#
# Also needs the image portus-test/mcp-everything:2.5.0
# (docker build -t portus-test/mcp-everything:2.5.0 -f tests/mcp/Dockerfile.everything tests/mcp),
# and python3 with PyJWT and cryptography to sign the test tokens.
# KEEP=1 leaves the cluster running. Keys and tokens reach curl on stdin.
set -euo pipefail
cd "$(dirname "$0")"
CLUSTER=${CLUSTER:-portus-upgrade-0110}
NS=portus
T=upgrade-test
REPO=$(cd ../.. && pwd)
TAG=${PORTUS_TAG:?set PORTUS_TAG to the tag of the images built from this checkout}
for i in "portus-gateway/controller:$TAG" "portus-gateway/dataplane:$TAG" "portus-gateway/ledger:$TAG" portus-test/mcp-everything:2.5.0; do
  docker image inspect "$i" >/dev/null 2>&1 || { echo "FAIL: no image $i; build it first"; exit 1; }
done
python3 -c 'import jwt, cryptography' 2>/dev/null || { echo "FAIL: python3 needs PyJWT and cryptography"; exit 1; }
if k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
  echo "FAIL: a cluster $CLUSTER exists already. Delete it first: k3d cluster delete $CLUSTER"
  exit 1
fi
WORK=$(mktemp -d)
export KUBECONFIG=$WORK/kubeconfig KUBECACHEDIR=$WORK/kube-cache
created=0
k="kubectl --request-timeout=30s"
cleanup() {
  local status=$?
  if ((created)); then
    if ((status != 0)); then
      echo; echo "== diagnostics"
      $k get pods -A -o wide || true
      $k get airoutes -n $T -o yaml | rg -A3 'type: (Accepted|ResolvedRefs)' || true
      $k logs -n $NS -l app.kubernetes.io/component=controller --tail=40 || true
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

ISSUER="http://issuer.$T.svc"
AUD=https://jwt.upgrade.test
# The issuer's signing key and its JWKS; `mint` signs claims read on stdin.
python3 - "$WORK" <<'EOF'
import json, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open(f"{sys.argv[1]}/key.pem", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
jwk.update(kid="k1", alg="RS256", use="sig")
open(f"{sys.argv[1]}/jwks.json", "w").write(json.dumps({"keys": [jwk]}))
EOF
mint() {
  python3 -c '
import json, sys, time, jwt
claims = json.load(sys.stdin)
claims.update(exp=int(time.time()) + 900, iat=int(time.time()))
print(jwt.encode(claims, open(sys.argv[1]).read(), algorithm="RS256", headers={"kid": "k1"}))' "$WORK/key.pem"
}

step "0.10.2 on a new cluster"
created=1
k3d cluster create "$CLUSTER" --image rancher/k3s:v1.36.4-k3s1 --k3s-arg "--disable=traefik@server:0" \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false --wait --timeout 180s >/dev/null
k3d kubeconfig get "$CLUSTER" >"$KUBECONFIG"
curl -fsSL --max-time 60 -o "$WORK/gateway-api.yaml" https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
$k apply --server-side -f "$WORK/gateway-api.yaml" >/dev/null
timeout 300 k3d image import -c "$CLUSTER" "portus-gateway/controller:$TAG" "portus-gateway/dataplane:$TAG" "portus-gateway/ledger:$TAG" portus-test/mcp-everything:2.5.0 >"$WORK/import.log" 2>&1 \
  || { cat "$WORK/import.log"; fail "k3d image import"; }
cat >"$WORK/values.yaml" <<EOF
aiGateway: {enabled: true}
dataplane: {service: {type: ClusterIP}}
EOF
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.10.2 -n $NS --create-namespace -f "$WORK/values.yaml" --wait --timeout 5m >/dev/null
helm list -n $NS -o json | jq -r '.[] | "\(.name) \(.chart) \(.app_version)"'

$k create namespace $T >/dev/null
$k create configmap issuer -n $T --from-file=keys="$WORK/jwks.json" \
  --from-literal=openid-configuration="{\"issuer\":\"$ISSUER\",\"jwks_uri\":\"$ISSUER/keys\"}" \
  --from-literal=default.conf='server { listen 80; default_type application/json; root /srv; }' >/dev/null
$k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: edge, namespace: $T}
spec:
  gatewayClassName: portus-gateway
  listeners: [{name: http, protocol: HTTP, port: 80}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: issuer, namespace: $T}
spec:
  replicas: 1
  selector: {matchLabels: {app: issuer}}
  template:
    metadata: {labels: {app: issuer}}
    spec:
      containers:
      - name: nginx
        image: nginx:1.29-alpine
        ports: [{containerPort: 80}]
        volumeMounts:
        - {name: issuer, mountPath: /srv/keys, subPath: keys}
        - {name: issuer, mountPath: /srv/.well-known/openid-configuration, subPath: openid-configuration}
        - {name: issuer, mountPath: /etc/nginx/conf.d/default.conf, subPath: default.conf}
      volumes: [{name: issuer, configMap: {name: issuer}}]
---
apiVersion: v1
kind: Service
metadata: {name: issuer, namespace: $T}
spec: {selector: {app: issuer}, ports: [{port: 80}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: everything, namespace: $T}
spec:
  replicas: 1
  selector: {matchLabels: {app: everything}}
  template:
    metadata: {labels: {app: everything}}
    spec: {containers: [{name: mcp, image: "portus-test/mcp-everything:2.5.0", imagePullPolicy: Never, env: [{name: HOST, value: 0.0.0.0}], ports: [{containerPort: 3001}]}]}
---
apiVersion: v1
kind: Service
metadata: {name: everything, namespace: $T}
spec: {selector: {app: everything}, ports: [{port: 3001}]}
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIProvider
metadata: {name: ev, namespace: $T}
spec: {type: mcp, url: "http://everything.$T.svc:3001"}
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIProvider
metadata: {name: fed, namespace: $T}
spec: {type: mcp-federation, members: [{name: ev, provider: ev}]}
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIRoute
metadata: {name: tools-key, namespace: $T}
spec:
  parentRefs: [{name: edge}]
  hostnames: [key.upgrade.test]
  auth: {apiKeys: {}}
  rules: [{providerRefs: [{name: ev}]}]
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIRoute
metadata: {name: tools-jwt, namespace: $T}
spec:
  parentRefs: [{name: edge}]
  hostnames: [jwt.upgrade.test]
  auth: {jwt: {issuer: "$ISSUER", audience: "$AUD", toolsClaim: tools}}
  rules: [{providerRefs: [{name: ev}]}]
---
apiVersion: portus-gateway.dev/v1beta1
kind: AIRoute
metadata: {name: tools-fed, namespace: $T}
spec:
  parentRefs: [{name: edge}]
  hostnames: [fed.upgrade.test]
  auth: {apiKeys: {}}
  rules: [{providerRefs: [{name: fed}]}]
---
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: $T}
spec: {containers: [{name: curl, image: "curlimages/curl:8.11.1", command: [sleep, infinity]}]}
EOF
for d in issuer everything; do $k rollout status -n $T deploy/$d --timeout=180s >/dev/null; done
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
# One MCP POST to host $1 with the credential header $2 (on curl's stdin):
# prints the response headers, a blank line, the body.
post() {
  local host=$1 cred=$2 body=$3 sid=${4:-}
  printf 'header = "%s"\n' "$cred" | $k exec -i -n $T client -- curl -s --max-time 20 -K - -D - \
    -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' ${sid:+-H "mcp-session-id: $sid"} \
    -d "$body" --resolve "$host:80:$GW" "http://$host/mcp"
}
# The JSON-RPC answer in a response from `post`, whether JSON or SSE.
answer() {
  python3 -c '
import json, sys
raw = sys.stdin.read().replace("\r\n", "\n")
body = raw.split("\n\n", 1)[1] if "\n\n" in raw else ""
for data in [l[5:].strip() for l in body.splitlines() if l.startswith("data:")] or [body]:
    try:
        msg = json.loads(data)
    except ValueError:
        continue
    if "result" in msg or "error" in msg:
        print(json.dumps(msg))
        break'
}
# A session on host $1 with credential header $2: prints its id.
session() {
  local sid
  sid=$(post "$1" "$2" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"upgrade-test","version":"1"}}}' \
    | tr -d '\r' | awk 'tolower($1) == "mcp-session-id:" { print $2 }')
  [[ -n $sid ]] || return 1
  post "$1" "$2" '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$sid" >/dev/null
  echo "$sid"
}
# The tool names host $1 lists for credential header $2, sorted, space-separated.
tools() {
  local sid
  sid=$(session "$1" "$2") || { echo "(no session)"; return; }
  post "$1" "$2" '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' "$sid" | answer | jq -r '[.result.tools[]?.name] | sort | join(" ")'
}
# Calls echo (or $3) on host $1 with credential header $2; prints the HTTP status.
call_echo() {
  local sid
  sid=$(session "$1" "$2") || { echo "(no session)"; return; }
  post "$1" "$2" "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"${3:-echo}\",\"arguments\":{\"message\":\"hi\"}}}" "$sid" \
    | tr -d '\r' | awk 'NR == 1 { print $2 }'
}
listed() { [[ $(tools "$1" "$2") == "$3" ]]; }

step "on 0.10.2: a key allowed echo only sees every tool, and calls echo"
echo_key=$(new_key '{"tenant":"upgrade","name":"echo-only","allowed_tools":["echo"]}')
[[ -n $echo_key ]] || fail "creating the key"
echo_ok() { [[ $(call_echo key.upgrade.test "x-api-key: $echo_key") == 200 ]]; }
retry 30 echo_ok || fail "echo on 0.10.2: $(call_echo key.upgrade.test "x-api-key: $echo_key")"
before=$(tools key.upgrade.test "x-api-key: $echo_key")
[[ $before == *echo* && $before != echo ]] || fail "0.10.2's tools/list for the echo-only key: $before"
echo "0.10.2 lists $(wc -w <<<"$before") tools to the echo-only key; tools/call echo -> 200"
export_rows() { ledger GET '/export.jsonl?after_id=0&limit=1000' | sed '$d' | grep .; }
# The data planes send their rows about once a second.
rows_ok() { (($(export_rows | grep -c '"tools/call"') > 0)); }
retry 15 rows_ok || fail "no tools/call row on 0.10.2"
ids_before=$(export_rows | jq -r .id | sort)
echo "$(wc -l <<<"$ids_before") usage rows on 0.10.2"

step "helm upgrade to this checkout"
helm upgrade portus "$REPO/deploy/helm" -n $NS -f "$WORK/values.yaml" \
  --set controller.image.repository=portus-gateway/controller --set controller.image.tag="$TAG" --set controller.image.pullPolicy=Never \
  --set dataplane.image.repository=portus-gateway/dataplane --set dataplane.image.tag="$TAG" --set dataplane.image.pullPolicy=Never \
  --set aiGateway.ledger.image.repository=portus-gateway/ledger --set aiGateway.ledger.image.tag="$TAG" --set aiGateway.ledger.image.pullPolicy=Never \
  --wait --timeout 5m >/dev/null
for d in $($k get deploy -n $NS -o name); do $k rollout status -n $NS "$d" --timeout=180s >/dev/null; done
for d in $($k get deploy -n $T -l gateway.portus.dev/name=edge -o name); do $k rollout status -n $T "$d" --timeout=180s >/dev/null; done
helm list -n $NS -o json | jq -r '.[] | "\(.name) \(.chart) \(.app_version)"'

step "on this checkout: tools/list lists only what the caller may call"
any_key=$(new_key '{"tenant":"upgrade","name":"any","allowed_tools":["*"]}')
fed_key=$(new_key '{"tenant":"upgrade","name":"fed-echo","allowed_tools":["ev.echo"]}')
user=$(mint <<<"{\"iss\":\"$ISSUER\",\"aud\":\"$AUD\",\"sub\":\"alice\",\"email\":\"alice@upgrade.test\",\"tools\":[\"echo\"]}")
agent=$(mint <<<"{\"iss\":\"$ISSUER\",\"aud\":\"$AUD\",\"sub\":\"alice\",\"email\":\"alice@upgrade.test\",\"tools\":[\"*\"],\"agent_tools\":[\"echo\"],\"act\":{\"sub\":\"agent:a/two\",\"act\":{\"sub\":\"agent:a/one\"}}}")
retry 30 listed key.upgrade.test "x-api-key: $echo_key" echo || fail "the echo-only key's tools/list: $(tools key.upgrade.test "x-api-key: $echo_key")"
echo "key allowed [echo]: echo"
all=$(tools key.upgrade.test "x-api-key: $any_key")
[[ $all == "$before" ]] || fail "a key allowed any tool should see what 0.10.2 listed: $all"
echo "key allowed [*]: all $(wc -w <<<"$all") tools, as before"
retry 30 listed jwt.upgrade.test "Authorization: Bearer $user" echo || fail "the user's JWT (tools [echo]): $(tools jwt.upgrade.test "Authorization: Bearer $user")"
echo "user JWT, tools [echo]: echo"
listed jwt.upgrade.test "Authorization: Bearer $agent" echo || fail "the agent's JWT (tools [*], agent_tools [echo]): $(tools jwt.upgrade.test "Authorization: Bearer $agent")"
echo "agent JWT, tools [*] capped by agent_tools [echo]: echo"
retry 15 listed fed.upgrade.test "x-api-key: $fed_key" ev.echo || fail "the federation key: $(tools fed.upgrade.test "x-api-key: $fed_key")"
echo "federation, key allowed [ev.echo]: ev.echo"

step "usage rows name who acted"
[[ $(call_echo jwt.upgrade.test "Authorization: Bearer $agent") == 200 ]] || fail "the agent's tools/call echo"
[[ $(call_echo jwt.upgrade.test "Authorization: Bearer $agent" add) == 403 ]] || fail "the agent's tools/call add should be refused"
[[ $(call_echo key.upgrade.test "x-api-key: $echo_key") == 200 ]] || fail "the key's tools/call echo"
delegated() { export_rows | jq -c 'select(.route_host == "jwt.upgrade.test" and .requested_model == "tools/call" and .refusal == "")' | tail -1; }
has_delegated() { [[ -n $(delegated) ]]; }
retry 15 has_delegated || fail "no row for the agent's call"
row=$(delegated)
[[ $(jq -c '[.actors, .issuer, .subject]' <<<"$row") == "[[\"agent:a/two\",\"agent:a/one\"],\"$ISSUER\",\"alice@upgrade.test\"]" ]] || fail "the delegated row: $row"
echo "the agent's call: $(jq -c '{subject, actors, issuer}' <<<"$row")"
refused=$(export_rows | jq -c 'select(.route_host == "jwt.upgrade.test" and .refusal == "tool_not_allowed")' | tail -1)
[[ $(jq -c '.actors' <<<"$refused") == '["agent:a/two","agent:a/one"]' ]] || fail "the refused call's row: $refused"
echo "the refused call names them too: $(jq -c '{refusal, actors}' <<<"$refused")"
keyrow=$(export_rows | jq -c 'select(.route_host == "key.upgrade.test" and .requested_model == "tools/call")' | tail -1)
[[ $(jq -c '[has("actors"), has("issuer")]' <<<"$keyrow") == '[false,false]' ]] || fail "a key's row: $keyrow"
echo "a key's row names neither"
missing=$(comm -23 <(echo "$ids_before") <(export_rows | jq -r .id | sort))
[[ -z $missing ]] || fail "rows from 0.10.2 no longer exported: ids $(echo $missing)"
echo "all $(wc -l <<<"$ids_before") rows from 0.10.2 still exported"
echo; echo "PASS"
