#!/usr/bin/env bash
# An upgrade from 0.8.3, the last release with the IdP kinds at v1alpha1, to
# this checkout, without its users noticing. On a new k3d cluster
# portus-upgrade: installs 0.8.3 from GHCR with the IdP and the objects in
# idp-0.8.3-fixtures.yaml, logs alice in through app1 with offline_access,
# then helm upgrades to this checkout's chart and images and checks:
#   (a) the OIDCClient Secrets are byte-for-byte unchanged;
#   (b) app1's refresh token from 0.8.3 still refreshes;
#   (c) app2 logs in through the issuer session made on 0.8.3, without the
#       upstream, and its code exchange succeeds;
#   (d) the IdP kinds are served as v1beta1 and v1alpha1, stored as v1beta1,
#       and an OIDCClient written as v1alpha1 after the upgrade is registered;
#   (e) the AIRoute with `requireApiKey: true` is open after the upgrade (the
#       field is gone, design D-11), and closed again once migrated to
#       `auth.apiKeys` as the CHANGELOG's Migration section says.
#
#   PORTUS_TAG=s9-123 tests/upgrade/idp-0.8.3.sh
#       # portus-gateway/{controller,dataplane,idp}:$PORTUS_TAG, built from this
#       # checkout with deploy/docker/Dockerfile.*.dev. The ledger stays at
#       # 0.8.3 (the chart's appVersion; its code is unchanged since).
#
# Needs docker, k3d, kubectl, helm, openssl, python3. Refuses to start if the
# cluster exists. Deletes it at exit unless KEEP=1. Exits non-zero on any
# failure, after printing the controller's and portus-idp's logs.
set -euo pipefail
cd "$(dirname "$0")"
CLUSTER=portus-upgrade
NS=portus
TAG=${PORTUS_TAG:?set PORTUS_TAG to the tag of the images built from this checkout}
for c in controller dataplane idp; do
  docker image inspect "portus-gateway/$c:$TAG" >/dev/null 2>&1 || { echo "FAIL: no image portus-gateway/$c:$TAG; build it first"; exit 1; }
done
if k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
  echo "FAIL: a cluster $CLUSTER exists already. Delete it first: k3d cluster delete $CLUSTER"
  exit 1
fi
WORK=$(mktemp -d)  # holds the issuer's TLS key
export KUBECONFIG=$WORK/kubeconfig KUBECACHEDIR=$WORK/kube-cache
created=0
k="kubectl --request-timeout=30s"
cleanup() {
  local status=$?
  if ((created)); then
    if ((status != 0)); then
      echo; echo "== diagnostics"
      $k get pods -A -o wide || true
      $k logs -n $NS -l app.kubernetes.io/component=controller --tail=60 || true
      $k logs -n $NS -l app.kubernetes.io/component=idp --tail=60 || true
    fi
    if [[ ${KEEP:-} == 1 ]]; then
      k3d kubeconfig merge "$CLUSTER" --kubeconfig-switch-context=false -o "$HOME/.kube/config" >/dev/null || true
      echo "KEEP=1: cluster $CLUSTER left running (kubectl --context k3d-$CLUSTER)"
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

VALUES=(--set idp.enabled=true --set aiGateway.enabled=true --set dataplane.service.type=ClusterIP --set dataplane.replicasPerGateway=1)
LOCAL=()
for c in controller dataplane idp; do
  LOCAL+=(--set "$c.image.repository=portus-gateway/$c" --set "$c.image.tag=$TAG" --set "$c.image.pullPolicy=Never")
done

step "0.8.3 on a new cluster"
created=1
k3d cluster create "$CLUSTER" --image rancher/k3s:v1.36.4-k3s1 --k3s-arg "--disable=traefik@server:0" --wait --timeout 180s >/dev/null
$k apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml >/dev/null
timeout 300 k3d image import -c "$CLUSTER" "portus-gateway/controller:$TAG" "portus-gateway/dataplane:$TAG" "portus-gateway/idp:$TAG" >/dev/null 2>&1
helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.8.3 -n $NS --create-namespace "${VALUES[@]}" --wait --timeout 5m >/dev/null
helm list -n $NS -o json | python3 -c "import sys, json; [print(r['name'], r['chart'], r['app_version']) for r in json.load(sys.stdin)]"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=login.upgrade.test -addext subjectAltName=DNS:login.upgrade.test \
  -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null
$k create configmap oidc-upstream -n $NS --from-file=config.json=../oidc/mock-upstream.json >/dev/null
$k apply -f idp-0.8.3-fixtures.yaml >/dev/null
$k create secret tls login-tls -n upgrade-test --cert "$WORK/tls.crt" --key "$WORK/tls.key" >/dev/null
$k rollout status -n $NS deploy/oidc-upstream --timeout=180s >/dev/null
$k rollout status -n upgrade-test deploy/echo --timeout=180s >/dev/null
$k wait -n $NS identityprovider/login --for=condition=Programmed --timeout=120s >/dev/null
$k wait -n upgrade-test oidcclient/app1 oidcclient/app2 --for=condition=Accepted --timeout=60s >/dev/null
$k wait -n upgrade-test gateway/login --for=condition=Programmed --timeout=180s >/dev/null
$k wait -n $NS pod/browser --for=condition=Ready --timeout=120s >/dev/null
GW=$($k get svc -n upgrade-test -l gateway.networking.k8s.io/gateway-name=login -o jsonpath='{.items[0].spec.clusterIP}')
echo "IdentityProvider login Programmed, OIDCClients app1 and app2 Accepted, Gateway at $GW"

# A request from the browser pod to the issuer (gw), the upstream (up) or the
# AIRoute (llm). Prints the status line, the headers and the body.
req() {
  local target=$1 url=$2; shift 2
  local args=(-sk -D - --max-time 30)
  case $target in
    gw) args+=(--resolve "login.upgrade.test:443:$GW"); url="https://login.upgrade.test$url" ;;
    llm) args+=(--resolve "llm.upgrade.test:80:$GW"); url="http://llm.upgrade.test$url" ;;
    up) ;;
  esac
  $k exec -n $NS browser -- curl "${args[@]}" "$@" "$url"
}
status() { head -1 <<<"$1" | awk '{print $2}'; }
location() { sed -n 's/^[Ll]ocation: //p' <<<"$1" | tr -d '\r'; }
cookies() { sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' <<<"$1" | grep -v '=$' | paste -sd ';' -; }
body() { awk 'body {print} /^\r?$/ {body=1}' <<<"$1"; }
json() { python3 -c "import sys, json; print(json.load(sys.stdin).get('$1', ''))"; }
creds() { echo "$($k get secret -n upgrade-test "$1-oidc" -o jsonpath='{.data.client_id}' | base64 -d):$($k get secret -n upgrade-test "$1-oidc" -o jsonpath='{.data.client_secret}' | base64 -d)"; }
code_of() { sed 's/.*[?&]code=\([^&]*\).*/\1/' <<<"$1"; }
llm() { req llm /v1/chat/completions -H 'content-type: application/json' -d '{"model":"m","messages":[{"role":"user","content":"hi"}]}'; }
llm_is() { [[ $(status "$(llm)") == "$1" ]]; }
secrets() { for a in app1 app2; do $k get secret -n upgrade-test "$a-oidc" -o jsonpath='{.data}'; echo; done; }
retry 60 req gw /.well-known/openid-configuration -f -o /dev/null >/dev/null 2>&1 || fail "the issuer never answered through the Gateway"

step "on 0.8.3: alice logs in through app1 with offline_access"
r=$(req gw "/authorize?client_id=$(creds app1 | cut -d: -f1)&redirect_uri=https%3A%2F%2Fapp1.upgrade.test%2Fcb&response_type=code&scope=openid%20email%20offline_access&state=s1&nonce=n1")
[[ $(status "$r") == 302 ]] || fail "authorize: $(head -1 <<<"$r")"
up=$(location "$r"); binding=$(cookies "$r")
[[ $up == http://oidc-upstream:8080/* ]] || fail "authorize did not go to the upstream: $up"
r=$(req up "$up"); back=$(location "$r")
r=$(req gw "${back#https://login.upgrade.test}" -H "Cookie: $binding")
[[ $(status "$r") == 302 ]] || fail "callback: $(head -1 <<<"$r") $(body "$r")"
session=$(cookies "$r"); app=$(location "$r")
[[ $app == https://app1.upgrade.test/cb?*state=s1* && -n $session ]] || fail "callback went to $app with cookies '$session'"
r=$(req gw /token -u "$(creds app1)" -d "grant_type=authorization_code&code=$(code_of "$app")&redirect_uri=https%3A%2F%2Fapp1.upgrade.test%2Fcb")
[[ $(status "$r") == 200 ]] || fail "code exchange: $(head -1 <<<"$r") $(body "$r")"
rt=$(body "$r" | json refresh_token)
[[ -n $rt ]] || fail "no refresh token"
echo "logged in: upstream login, session cookie ${session%%=*}, refresh token from /token"
secrets >"$WORK/secrets.before"
echo "OIDCClient Secrets recorded: $(wc -c <"$WORK/secrets.before") bytes"
retry 60 llm_is 401 || fail "the AIRoute with requireApiKey: true did not refuse a request without credentials"
echo "AIRoute llm (requireApiKey: true), no credentials -> 401"

step "helm upgrade to this checkout ($TAG)"
helm upgrade portus ../../deploy/helm -n $NS "${VALUES[@]}" "${LOCAL[@]}" --wait --timeout 5m >/dev/null
helm list -n $NS -o json | python3 -c "import sys, json; [print(r['name'], r['chart'], 'revision', r['revision'], r['status']) for r in json.load(sys.stdin)]"
DP=$($k get deploy -n upgrade-test -l gateway.portus.dev/name=login -o name)
retry 60 bash -c "$k get -n upgrade-test $DP -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -q ':$TAG\$'" || fail "the Gateway's dataplane was not moved to $TAG"
$k rollout status -n upgrade-test "$DP" --timeout=180s >/dev/null
$k rollout status -n $NS deploy -l app.kubernetes.io/component=idp --timeout=180s >/dev/null
$k rollout status -n $NS deploy -l app.kubernetes.io/component=controller --timeout=180s >/dev/null
$k get pods -n $NS -o custom-columns=POD:.metadata.name,IMAGE:.spec.containers[0].image,RESTARTS:.status.containerStatuses[0].restartCount --no-headers | grep -v -e browser -e oidc-upstream
$k get pods -n upgrade-test -o custom-columns=POD:.metadata.name,IMAGE:.spec.containers[0].image --no-headers | grep -v echo
retry 60 req gw /.well-known/openid-configuration -f -o /dev/null >/dev/null 2>&1 || fail "the issuer never answered after the upgrade"

step "(a) OIDCClient Secrets unchanged"
secrets >"$WORK/secrets.after"
cmp "$WORK/secrets.before" "$WORK/secrets.after" || fail "an OIDCClient Secret changed"
echo "app1-oidc, app2-oidc: identical ($(wc -c <"$WORK/secrets.after") bytes)"

step "(b) the refresh token from 0.8.3 refreshes"
r=$(req gw /token -u "$(creds app1)" -d "grant_type=refresh_token&refresh_token=$rt")
[[ $(status "$r") == 200 ]] || fail "refresh: $(head -1 <<<"$r") $(body "$r")"
[[ -n $(body "$r" | json refresh_token) && -n $(body "$r" | json access_token) ]] || fail "refresh answer lacks tokens: $(body "$r")"
echo "/token refresh_token -> 200, new access and refresh tokens"

step "(c) app2 logs in through the 0.8.3 issuer session, without the upstream"
r=$(req gw "/authorize?client_id=$(creds app2 | cut -d: -f1)&redirect_uri=https%3A%2F%2Fapp2.upgrade.test%2Fcb&response_type=code&scope=openid%20email&state=s2&nonce=n2" -H "Cookie: $session")
app=$(location "$r")
[[ $(status "$r") == 302 && $app == https://app2.upgrade.test/cb?*code=*state=s2* ]] || fail "authorize for app2 went to $app (an upstream login, or a refusal): $(head -1 <<<"$r")"
echo "/authorize app2 with the session cookie -> 302 straight to app2 with a code"
r=$(req gw /token -u "$(creds app2)" -d "grant_type=authorization_code&code=$(code_of "$app")&redirect_uri=https%3A%2F%2Fapp2.upgrade.test%2Fcb")
[[ $(status "$r") == 200 ]] || fail "app2 code exchange: $(head -1 <<<"$r") $(body "$r")"
sub=$(body "$r" | json id_token | cut -d. -f2 | python3 -c "import sys, base64, json; s = sys.stdin.read().strip(); print(json.loads(base64.urlsafe_b64decode(s + '=' * (-len(s) % 4)))['sub'])")
echo "/token code for app2 -> 200, ID token for sub $sub"

step "(d) served as v1beta1 and v1alpha1, stored as v1beta1"
rm -rf "$KUBECACHEDIR"
for v in v1beta1 v1alpha1; do
  echo "\$ kubectl get identityproviders.$v.portus-gateway.dev -n $NS"
  $k get "identityproviders.$v.portus-gateway.dev" -n $NS -o jsonpath='{range .items[*]}{.apiVersion} {.metadata.name}{"\n"}{end}'
  [[ $($k get "identityproviders.$v.portus-gateway.dev" -n $NS login -o jsonpath='{.apiVersion}') == "portus-gateway.dev/$v" ]] || fail "identityprovider/login not served as $v"
done
for crd in identityproviders oidcclients agents; do
  line=$($k get crd "$crd.portus-gateway.dev" -o jsonpath='{range .spec.versions[*]}{.name}:served={.served},storage={.storage} {end}storedVersions={.status.storedVersions}')
  echo "$crd: $line"
  [[ $line == *"v1beta1:served=true,storage=true"* && $line == *"v1alpha1:served=true,storage=false"* && $line == *storedVersions=*v1beta1* ]] || fail "$crd versions"
done
$k apply -f - >/dev/null <<'YAML'
apiVersion: portus-gateway.dev/v1alpha1
kind: OIDCClient
metadata:
  name: app3
  namespace: upgrade-test
spec:
  identityProviderRef:
    name: login
    namespace: portus
  type: Confidential
  redirectURIs:
    - https://app3.upgrade.test/cb
YAML
$k wait -n upgrade-test oidcclient/app3 --for=condition=Accepted --timeout=60s >/dev/null
retry 30 $k get secret -n upgrade-test app3-oidc -o name >/dev/null 2>&1 || fail "no Secret for app3"
echo "OIDCClient app3 applied as v1alpha1 after the upgrade: Accepted, clientID $($k get oidcclient -n upgrade-test app3 -o jsonpath='{.status.clientID}'), Secret app3-oidc written"

step "(e) the AIRoute that had requireApiKey: true (design D-11)"
echo "spec after the upgrade: $($k get airoute -n upgrade-test llm -o jsonpath='{.spec}')"
retry 60 llm_is 200 || fail "the AIRoute did not open after the upgrade: $(head -1 <<<"$(llm)")"
r=$(llm)
grep -q '^Hostname: echo-' <<<"$(body "$r")" || fail "the answer did not come from the echo backend: $(body "$r" | head -3)"
echo "no credentials -> $(status "$r") from the echo backend: open, as D-11 accepts"
$k patch airoute -n upgrade-test llm --type merge -p '{"spec":{"auth":{"apiKeys":{}}}}' >/dev/null
retry 60 llm_is 401 || fail "the AIRoute migrated to auth.apiKeys still answers without credentials"
echo "migrated to auth: {apiKeys: {}} -> no credentials -> 401"

echo
echo "PASS: 0.8.3 -> $TAG kept the OIDCClient Secrets, the session and the refresh token; the IdP kinds are v1beta1 with v1alpha1 still served"
