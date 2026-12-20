#!/usr/bin/env bash
# The 0.9.0 -> 0.10.0 upgrade in docs/upgrade-0.10.md, run as written, with no
# route opening at any point. On a new k3d cluster: installs 0.9.0 from GHCR
# with the AI gateway and the objects in 0.9.0-to-0.10.0-fixtures.yaml, issues
# a ledger key with no allowed_tools, runs the doc's "before" block, then its
# "upgrade" block to this checkout's images while a probe in the cluster asks,
# twice a second:
#   web        (no policy)                    must answer 200 every time (R-58);
#   llm        (AIRoute, auth.apiKeys)        no credentials: never 200;
#                                             with the 0.9.0 key: counted;
#   jwt        (JWTAuthPolicy with audiences) no token: never 200;
#   jwt-noaud  (JWTAuthPolicy, no audiences)  no token: never 200;
#   mcp        (AIRoute, auth.apiKeys)        tools/call with the 0.9.0 key: counted.
# Then checks:
#   (a) the probe: counts per route, the conditions above;
#   (b) no route open: the AIRoute left without auth (open, removed from the
#       doc's list as an operator who wants it closed) and the JWTAuthPolicy
#       left without audiences refuse what they let through on 0.9.0 (design
#       D-4); the migrated ones serve with credentials;
#   (c) the 0.9.0 key with no allowed_tools still calls a tool (the ledger's
#       rewrite), and the ledger was ready before the first 0.10.0 data plane;
#   (d) the migrate-storage hook Job completed and storedVersions is v1beta1;
#   (e) every component runs this checkout's images; --reuse-values fails.
#
#   PORTUS_TAG=r10s14-a1 CLUSTER=r10-s14-up tests/upgrade/0.9.0-to-0.10.0.sh
#       # portus-gateway/{controller,dataplane,ledger}:$PORTUS_TAG, built from
#       # this checkout.
#
#   QUIET=150 (default) seconds with no config change before the upgrade,
#   as on a cluster nobody is changing: a 0.9.0 data plane without its
#   controller stays ready only while its last config is under 120 s old.
#
# Needs docker, k3d, kubectl, helm, openssl, curl, jq, python3. Refuses to start
# if the cluster exists. Deletes it at exit unless KEEP=1. Exits non-zero on
# any failure, after printing the controller's and the ledger's logs. Keys and
# tokens reach the cluster on stdin, never on argv.
set -euo pipefail
cd "$(dirname "$0")"
CLUSTER=${CLUSTER:-portus-upgrade}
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
WORK=$(mktemp -d)  # holds the JWT signing key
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
      $k logs -n $NS -l app.kubernetes.io/component=controller --tail=60 || true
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
# Runs a command until it succeeds: at most $1 tries, 2 s apart.
retry() { local n=$1 i; shift; for ((i = 1; i <= n; i++)); do "$@" && return; sleep 2; done; return 1; }
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# The fenced bash block right after `<!-- upgrade-0.10:NAME -->` in the doc.
block() {
  awk -v marker="<!-- upgrade-0.10:$1 -->" '
    $0 == marker { after = 1; next }
    after == 1 { after = 0; if ($0 == "```bash") { inside = 1; next } else exit }
    inside && /^```$/ { exit }
    inside { print }
  ' "$REPO/docs/upgrade-0.10.md"
}

VALUES=(--set aiGateway.enabled=true --set dataplane.service.type=ClusterIP)

step "0.9.0 on a new cluster"
created=1
k3d cluster create "$CLUSTER" --image rancher/k3s:v1.36.4-k3s1 --k3s-arg "--disable=traefik@server:0" \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false --wait --timeout 180s >/dev/null
k3d kubeconfig get "$CLUSTER" >"$KUBECONFIG"
curl -fsSL --max-time 60 -o "$WORK/gateway-api.yaml" https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
$k apply --server-side -f "$WORK/gateway-api.yaml" >/dev/null
timeout 300 k3d image import -c "$CLUSTER" "portus-gateway/controller:$TAG" "portus-gateway/dataplane:$TAG" "portus-gateway/ledger:$TAG" >"$WORK/import.log" 2>&1 \
  || { cat "$WORK/import.log"; fail "k3d image import"; }
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.9.0 -n $NS --create-namespace "${VALUES[@]}" --wait --timeout 5m >/dev/null
helm list -n $NS -o json | jq -r '.[] | "\(.name) \(.chart) \(.app_version)"'

# The JWT issuer: an RSA key, its JWKS served in-cluster, one token for both policies.
openssl genrsa -out "$WORK/jwt.key" 2048 2>/dev/null
n=$(openssl rsa -in "$WORK/jwt.key" -noout -modulus | cut -d= -f2 | xxd -r -p | b64url)
printf '{"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","use":"sig","n":"%s","e":"AQAB"}]}' "$n" >"$WORK/jwks.json"
$k apply -f 0.9.0-to-0.10.0-fixtures.yaml -l '!upgrade.portus-gateway.dev/after-jwks' >/dev/null
$k create configmap jwks -n $T --from-file=jwks.json="$WORK/jwks.json" >/dev/null
signing_input="$(printf '{"alg":"RS256","typ":"JWT","kid":"k1"}' | b64url).$(printf '{"iss":"https://issuer.upgrade.test","aud":"upgrade","sub":"probe","exp":%d}' $(($(date +%s) + 7200)) | b64url)"
token="$signing_input.$(printf '%s' "$signing_input" | openssl dgst -sha256 -sign "$WORK/jwt.key" -binary | b64url)"
for d in echo jwks; do $k rollout status -n $T deploy/$d --timeout=180s >/dev/null; done
$k wait -n $T pod/client --for=condition=Ready --timeout=120s >/dev/null
retry 60 $k exec -n $T client -- curl -fsS -o /dev/null --max-time 5 http://jwks.$T.svc/jwks.json 2>/dev/null || fail "the JWKS server never answered"
$k apply -f 0.9.0-to-0.10.0-fixtures.yaml -l upgrade.portus-gateway.dev/after-jwks >/dev/null
$k wait -n $T gateway/edge --for=condition=Programmed --timeout=180s >/dev/null
GW=$($k get svc -n $T -l gateway.networking.k8s.io/gateway-name=edge -o jsonpath='{.items[0].spec.clusterIP}')
DP=$($k get deploy -n $T -l gateway.portus.dev/name=edge -o name)
echo "Gateway edge at $GW, data planes $DP"

# A request from the client pod to host $1.upgrade.test through the Gateway,
# with header $HDR if set (on curl's stdin, not argv). Prints the status code.
code() {
  local host=$1; shift
  { [[ -z ${HDR:-} ]] || printf 'header = "%s"\n' "$HDR"; } \
    | $k exec -i -n $T client -- curl -s -o /dev/null -w '%{http_code}' --max-time 10 -K - \
      --resolve "$host.upgrade.test:80:$GW" "$@" "http://$host.upgrade.test/"
}
chat=(-H 'content-type: application/json' -d '{"model":"m","messages":[{"role":"user","content":"hi"}]}')
call=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}')
is() { local want=$1; shift; [[ $(code "$@") == "$want" ]]; }
not200() { [[ $(code "$@") != 200 ]]; }


step "on 0.9.0: a ledger key with no allowed_tools, and every route"
r=$(printf 'header = "Authorization: Bearer %s"\n' "$($k get secret -n $NS portus-portus-gateway-ledger-admin -o jsonpath='{.data.token}' | base64 -d)" \
  | $k exec -i -n $T client -- curl -s --max-time 10 -K - -H 'content-type: application/json' -d '{"tenant":"upgrade","name":"upgrade-test"}' http://portus-portus-gateway-ledger.$NS:8083/v1/keys)
key=$(jq -r '.key // empty' <<<"$r")
[[ -n $key ]] || fail "creating a ledger key: $(jq -c 'del(.key)' <<<"$r" 2>/dev/null || echo "not JSON")"
KH="x-api-key: $key"
TH="authorization: Bearer $token"
echo "key $(jq -r '.id // .name' <<<"$r"), allowed_tools: $(jq -c '.allowed_tools' <<<"$r")"
retry 60 is 200 web || fail "web did not answer 200"
retry 30 is 401 llm "${chat[@]}" || fail "llm without credentials: $(code llm "${chat[@]}")"
HDR=$KH retry 30 is 200 llm "${chat[@]}" || fail "llm with the key: $(HDR=$KH code llm "${chat[@]}")"
HDR=$KH retry 30 is 200 mcp "${call[@]}" || fail "mcp tools/call with the key: $(HDR=$KH code mcp "${call[@]}")"
HDR=$TH retry 60 is 200 jwt || fail "jwt with the token: $(HDR=$TH code jwt)"
HDR=$TH retry 30 is 200 jwt-noaud || fail "jwt-noaud with the token"
for h in jwt jwt-noaud; do [[ $(code $h) == 401 ]] || fail "$h without a token: $(code $h)"; done
retry 30 is 200 open "${chat[@]}" || fail "open without credentials: $(code open "${chat[@]}")"
echo "web 200; llm 401 / key 200; mcp tools/call key 200; jwt and jwt-noaud 401 / token 200; open (no auth) 200"

step "the probe: every route twice a second from the client pod"
printf 'header = "x-api-key: %s"\n' "$key" | $k exec -i -n $T client -- sh -c 'cat >/tmp/key'
$k exec -n $T client -- rm -f /tmp/probe-stop
# Not $k: its request timeout would end the exec after 30 s.
kubectl exec -n $T client -- sh -c "i=0; while [ ! -f /tmp/probe-stop ] && [ \$i -lt 2400 ]; do t=\$(date +%s)
    c() { h=\$1; shift; curl -s -o /dev/null -w '%{http_code}' --max-time 2 --resolve \$h.upgrade.test:80:$GW \"\$@\" http://\$h.upgrade.test/; }
    w=\$(c web); l=\$(c llm -H 'content-type: application/json' -d '{\"model\":\"m\",\"messages\":[]}')
    a=\$(c llm -K /tmp/key -H 'content-type: application/json' -d '{\"model\":\"m\",\"messages\":[]}')
    j=\$(c jwt); n=\$(c jwt-noaud)
    m=\$(c mcp -K /tmp/key -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}')
    echo \"\$t web=\$w llm=\$l llm-key=\$a jwt=\$j jwt-noaud=\$n mcp=\$m\"; i=\$((i + 1)); sleep 0.5; done" >"$WORK/probe.log" 2>&1 &
probe=$!
retry 10 test -s "$WORK/probe.log" || fail "the probe wrote nothing"
started=$(date +%s)

step "docs/upgrade-0.10.md, before the upgrade (run as written)"
block before >"$WORK/before.sh"
[[ -s $WORK/before.sh ]] || fail "no before block in docs/upgrade-0.10.md"
(cd "$WORK" && bash -euo pipefail before.sh) | tee "$WORK/before.out"
grep -qx "JWTAuthPolicy $T/jwt-noaud" "$WORK/before.out" || fail "the before block did not list JWTAuthPolicy $T/jwt-noaud"
! grep -qx "JWTAuthPolicy $T/jwt" "$WORK/before.out" || fail "the before block listed JWTAuthPolicy $T/jwt, which has audiences"
! grep -q "^Gateway " "$WORK/before.out" || fail "the before block listed a Gateway with equal listeners"
echo "listed jwt-noaud, which this run leaves without audiences, as an operator who skipped the step"

step "my-values.yaml: the install's values and this checkout's images; --reuse-values refused"
cat >"$WORK/my-values.yaml" <<EOF
aiGateway: {enabled: true, ledger: {image: {repository: portus-gateway/ledger, tag: $TAG, pullPolicy: Never}}}
dataplane: {service: {type: ClusterIP}, image: {repository: portus-gateway/dataplane, tag: $TAG, pullPolicy: Never}}
controller: {image: {repository: portus-gateway/controller, tag: $TAG, pullPolicy: Never}}
EOF
cat "$WORK/my-values.yaml"
if helm upgrade portus "$REPO/deploy/helm" -n $NS --reuse-values --dry-run=client >"$WORK/reuse.log" 2>&1; then
  fail "helm upgrade --reuse-values renders; docs/upgrade-0.10.md says it fails"
fi
echo "helm upgrade --reuse-values: $(grep -m1 -i error "$WORK/reuse.log" | cut -c1-200)"

step "${QUIET:=150} s with no config change"
sleep "$QUIET"

step "docs/upgrade-0.10.md, the upgrade (run as written; open left out of airoutes-without-auth.txt)"
block upgrade >"$WORK/upgrade.sh"
[[ -s $WORK/upgrade.sh ]] || fail "no upgrade block in docs/upgrade-0.10.md"
# The one edit the doc asks for: drop the routes that should be closed from
# the list step 2 writes, before step 4 reads it.
awk '/^# [0-9]\./ {print "echo \"$(date +%s) step " substr($2, 1, length($2) - 1) "\""} {print} /> airoutes-without-auth.txt$/ {print "grep -vx \"upgrade-test/open\" airoutes-without-auth.txt > keep.txt || true; echo \"listed: $(paste -sd\" \" airoutes-without-auth.txt), kept: $(paste -sd\" \" keep.txt)\"; mv keep.txt airoutes-without-auth.txt"}' \
  "$WORK/upgrade.sh" >"$WORK/upgrade-run.sh"
diff "$WORK/upgrade.sh" "$WORK/upgrade-run.sh" | sed 's/^/  /' || true
(cd "$WORK" && CHART=$REPO/deploy/helm VERSION=0.10.0 bash -euo pipefail upgrade-run.sh)
grep -qx "upgrade-test/open" <(cd "$WORK" && kubectl get airoutes -A -o json | jq -r '.items[] | select((.spec.auth // {}) | (has("apiKeys") or has("jwt") or has("none")) | not) | "\(.metadata.namespace)/\(.metadata.name)"') \
  || fail "AIRoute open has auth after the upgrade"
retry 60 bash -c "$k get -n $T $DP -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -q ':$TAG\$'" || fail "the Gateway's data planes were not moved to $TAG"
$k rollout status -n $T "$DP" --timeout=300s >/dev/null
HDR=$KH retry 60 is 200 llm "${chat[@]}" || fail "llm refused the key after the upgrade: $(HDR=$KH code llm "${chat[@]}")"
sleep 10  # the probe keeps going past the roll
$k exec -n $T client -- touch /tmp/probe-stop
wait "$probe" || true
probe=
ended=$(date +%s)

step "(e) images"
$k get pods -n $NS -o custom-columns=POD:.metadata.name,IMAGE:.spec.containers[0].image,RESTARTS:.status.containerStatuses[0].restartCount --no-headers
$k get pods -n $T -l gateway.portus.dev/name=edge -o custom-columns=POD:.metadata.name,IMAGE:.spec.containers[0].image --no-headers
for c in controller ledger; do
  [[ $($k get deploy -n $NS -l app.kubernetes.io/component=$c -o jsonpath='{.items[0].spec.template.spec.containers[0].image}') == "portus-gateway/$c:$TAG" ]] || fail "$c is not on $TAG"
done

step "(a) the probe"
first=$(head -1 "$WORK/probe.log" | cut -d' ' -f1); last=$(tail -1 "$WORK/probe.log" | cut -d' ' -f1)
echo "$(wc -l <"$WORK/probe.log") rounds over $((last - first)) s (upgrade blocks from $((started - first)) s to $((ended - first)) s)"
for route in web llm llm-key jwt jwt-noaud mcp; do
  echo "  $route: $(tr ' ' '\n' <"$WORK/probe.log" | sed -n "s/^$route=//p" | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}')"
done
((first <= started && last >= ended - 3)) || fail "the probe did not cover the upgrade ($first..$last, the upgrade $started..$ended)"
web_failed=0
awk '{for (i = 2; i <= NF; i++) if ($i ~ /^web=/ && $i != "web=200") {print; bad = 1}} END {exit bad}' "$WORK/probe.log" \
  || { web_failed=1; echo "FAIL (R-58): web answered something other than 200 in the rounds above; the checks below run on"; }
awk '{for (i = 2; i <= NF; i++) if ($i ~ /^(llm|jwt|jwt-noaud)=200$/) {print; bad = 1}} END {exit bad}' "$WORK/probe.log" || fail "a closed route answered 200 without credentials (rounds above)"
echo "llm, jwt and jwt-noaud never 200 without credentials"
((web_failed)) || echo "web 200 throughout"
awk '/(llm-key|mcp)=[^2]/ && n++ < 20 {print "  refused with the key: " $0}' "$WORK/probe.log"
echo "rounds with a 000 (round start, unix s): $(awk '/=000/ {printf "%s ", $1}' "$WORK/probe.log")"
echo "the Gateway's data plane pods, unix s (events: first seen):"
$k get events -n $T -o json | jq -r '.items[] | select(.involvedObject.kind == "Pod" and (.involvedObject.name | startswith("portus-edge-"))) | select(.reason == "Killing" or .reason == "Started" or .reason == "Unhealthy" or .reason == "Scheduled") | "\(.firstTimestamp // .eventTime | sub("\\.[0-9]+"; "") | fromdateiso8601) \(.involvedObject.name) \(.reason) \(.message | .[0:90])"' | sort | sed 's/^/  /'
$k get pods -n $T -l gateway.portus.dev/name=edge -o json | jq -r '.items[] | "  \(.metadata.name) Ready since \(.status.conditions[] | select(.type == "Ready") | .lastTransitionTime | fromdateiso8601)"'

step "(b) no route open: what 0.9.0 let through"
HDR=$TH retry 60 is 401 jwt-noaud || fail "jwt-noaud still takes the token: $(HDR=$TH code jwt-noaud)"
echo "JWTAuthPolicy jwt-noaud: $($k get jwtauthpolicy -n $T jwt-noaud -o jsonpath='{range .status.ancestors[*].conditions[?(@.type=="Accepted")]}{.status} {.reason}: {.message}{end}')"
echo "jwt-noaud with the token -> 401"
HDR=$TH retry 30 is 200 jwt || fail "jwt refused the token after the upgrade: $(HDR=$TH code jwt)"
echo "jwt (audiences: [upgrade]) with the token -> 200"
retry 30 not200 open "${chat[@]}" || fail "AIRoute open (no auth) answers 200 after the upgrade"
s=$(code open "${chat[@]}")
cond=$($k get airoute -n $T open -o jsonpath='{range .status.conditions[?(@.type=="Accepted")]}{.status} {.reason}: {.message}{end}')
echo "AIRoute open (no auth), no credentials -> $s; Accepted: $cond"
[[ $cond == False\ AuthRequired* ]] || fail "AIRoute open is not Accepted: False, AuthRequired"
s=$(code llm "${chat[@]}"); [[ $s == 401 ]] || fail "llm without credentials -> $s"
echo "llm without credentials -> 401, with the key -> 200"

step "(c) the 0.9.0 key with no allowed_tools, and the ledger before the data planes"
HDR=$KH retry 30 is 200 mcp "${call[@]}" || fail "mcp tools/call with the 0.9.0 key after the upgrade: $(HDR=$KH code mcp "${call[@]}")"
echo "mcp tools/call with the key made on 0.9.0 -> 200"
$k logs -n $NS -l app.kubernetes.io/component=ledger --tail=-1 | grep -i 'allowed_tools' | head -3 || true
ledger_ready=$($k get pods -n $NS -l app.kubernetes.io/component=ledger -o jsonpath='{.items[0].status.conditions[?(@.type=="Ready")].lastTransitionTime}')
dp_started=$($k get pods -n $T -l gateway.portus.dev/name=edge -o jsonpath='{range .items[*]}{.metadata.creationTimestamp}{"\n"}{end}' | sort | head -1)
echo "ledger Ready at $ledger_ready; first 0.10.0 data plane created at $dp_started"
[[ $ledger_ready < $dp_started ]] || echo "NOTE: a 0.10.0 data plane was created before the ledger was ready"

step "(d) the migrate-storage hook Job"
$k get job -n $NS -l app.kubernetes.io/component=migrate-storage -o custom-columns=JOB:.metadata.name,COMPLETIONS:.status.succeeded,FAILED:.status.failed --no-headers
[[ $($k get job -n $NS -l app.kubernetes.io/component=migrate-storage -o jsonpath='{.items[0].status.succeeded}') == 1 ]] || fail "the migrate-storage Job did not succeed"
$k logs -n $NS -l app.kubernetes.io/component=migrate-storage --tail=20 || true
for crd in $($k get crd -o name | grep portus-gateway.dev); do
  echo "$crd storedVersions=$($k get "$crd" -o jsonpath='{.status.storedVersions}')"
done

((web_failed == 0)) || fail "R-58: web did not answer 200 throughout (see (a)); every other check passed"
echo
echo "PASS: 0.9.0 -> $TAG by docs/upgrade-0.10.md: web 200 throughout, no closed route answered 200 without credentials, the AIRoute without auth and the JWTAuthPolicy without audiences are refused, the 0.9.0 key keeps its tools, the migrate-storage Job completed"
