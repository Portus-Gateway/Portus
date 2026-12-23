#!/usr/bin/env bash
# An upgrade from 0.8.3, the last release with the IdP kinds at v1alpha1, to
# this checkout, following the CHANGELOG's Migration procedure, without its
# users noticing. On a new k3d cluster portus-upgrade: installs 0.8.3 from
# GHCR with the IdP and the objects in idp-0.8.3-fixtures.yaml, logs alice in
# through app1 with offline_access, issues a ledger key, then upgrades as the
# procedure says (controller to 0, the new AIRoute CRD, AIRoutes migrated,
# helm upgrade) while a probe asks the migrated AIRoute without credentials
# twice a second, and checks:
#   (a) the OIDCClient Secrets are byte-for-byte unchanged;
#   (b) app1's refresh token from 0.8.3 still refreshes;
#   (c) app2 logs in through the issuer session made on 0.8.3, without the
#       upstream, and its code exchange succeeds;
#   (d) the IdP kinds are served as v1beta1 and v1alpha1, stored as v1beta1;
#       the Agent made on 0.8.3 reads back as v1beta1, still Accepted; an
#       OIDCClient written as v1alpha1 after the upgrade is registered;
#   (e) the migrated AIRoute never answered 200 without credentials, and does
#       with the ledger key; the AIRoute left unmigrated is open (design D-11);
#   (f) helm rollback to 0.8.3 fails on the IdP CRDs after it has put back
#       the 0.8.3 workloads and AIRoute CRD, which opens the migrated AIRoute;
#       the recovery in docs/deployment.md closes it and runs 0.8.3 with the
#       new IdP CRDs kept, and the session from before the upgrade still works.
#
#   PORTUS_TAG=s9-123 tests/upgrade/idp-0.8.3.sh
#   PORTUS_TAG=s9-123 MODE=go-back tests/upgrade/idp-0.8.3.sh
#       # after the migration, runs "Going back to 0.8.3" from
#       # docs/deployment.md as written (the probe still running), checks 0.8.3,
#       # migrates to this checkout again and checks the CRDs are the release's
#       # again; skips (a) to (f) and migrates every AIRoute.
#       # portus-gateway/{controller,dataplane,idp}:$PORTUS_TAG, built from this
#       # checkout with deploy/docker/Dockerfile.*.dev. The ledger stays at
#       # 0.8.3 (the chart's appVersion; its code is unchanged since).
#
# Needs docker, k3d, kubectl, helm, openssl, curl, jq, python3. Refuses to start
# if the cluster exists. Deletes it at exit unless KEEP=1. Exits non-zero on
# any failure, after printing the controller's and portus-idp's logs.
# Secrets and tokens reach curl on stdin (-K -), never on argv, and response
# bodies are printed with their tokens redacted.
set -euo pipefail
cd "$(dirname "$0")"
CLUSTER=portus-upgrade
NS=portus
CHART=../../deploy/helm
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
curl -fsSL --max-time 60 -o "$WORK/gateway-api.yaml" https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
$k apply --server-side -f "$WORK/gateway-api.yaml" >/dev/null
timeout 300 k3d image import -c "$CLUSTER" "portus-gateway/controller:$TAG" "portus-gateway/dataplane:$TAG" "portus-gateway/idp:$TAG" >"$WORK/import.log" 2>&1 \
  || { cat "$WORK/import.log"; fail "k3d image import"; }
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
$k wait -n upgrade-test agent/triage --for=condition=Accepted --timeout=60s >/dev/null
$k wait -n upgrade-test gateway/login --for=condition=Programmed --timeout=180s >/dev/null
$k wait -n $NS pod/browser --for=condition=Ready --timeout=120s >/dev/null
GW=$($k get svc -n upgrade-test -l gateway.networking.k8s.io/gateway-name=login -o jsonpath='{.items[0].spec.clusterIP}')
agent_id=$($k get agent -n upgrade-test triage -o jsonpath='{.status.agentID}')
echo "IdentityProvider login Programmed; OIDCClients app1, app2 and Agent triage ($agent_id) Accepted; Gateway at $GW"

# A request from the browser pod to the issuer (gw), the upstream (up), an
# AIRoute's host (llm, unmigrated) or the ledger's admin API. curl reads a
# config from stdin (-K -): callers put credentials, cookies and form data
# there, never on argv. Prints the status line, the headers and the body.
req() {
  local target=$1 url=$2; shift 2
  local args=(-sk -D - --max-time 30 -K -)
  case $target in
    gw) args+=(--resolve "login.upgrade.test:443:$GW"); url="https://login.upgrade.test$url" ;;
    llm | unmigrated) args+=(--resolve "$target.upgrade.test:80:$GW"); url="http://$target.upgrade.test$url" ;;
    ledger) url="http://portus-portus-gateway-ledger:8083$url" ;;
    up) ;;
  esac
  $k exec -i -n $NS browser -- curl "${args[@]}" "$@" "$url"
}
status() { head -1 <<<"$1" | awk '{print $2}'; }
location() { sed -n 's/^[Ll]ocation: //p' <<<"$1" | tr -d '\r'; }
cookies() { sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' <<<"$1" | awk '!/=$/' | paste -sd ';' -; }
body() { awk 'body {print} /^\r?$/ {body=1}' <<<"$1"; }
# For messages: token values, codes and keys replaced.
redact() { sed -E 's/"(access_token|id_token|refresh_token|key)" *: *"[^"]*"/"\1":"<redacted>"/g; s/code=[^&" ]*/code=<redacted>/g'; }
json() { python3 -c "import sys, json; print(json.load(sys.stdin).get('$1', ''))"; }
secret_field() { $k get secret -n "$1" "$2" -o jsonpath="{.data.$3}" | base64 -d; }
user() { printf 'user = "%s:%s"\n' "$(secret_field upgrade-test "$1-oidc" client_id)" "$(secret_field upgrade-test "$1-oidc" client_secret)"; }
code_of() { sed 's/.*[?&]code=\([^&]*\).*/\1/' <<<"$1"; }
chat=(-H 'content-type: application/json' -d '{"model":"m","messages":[{"role":"user","content":"hi"}]}')
llm() { req "${1:-llm}" /v1/chat/completions "${chat[@]}" </dev/null; }
llm_is() { [[ $(status "$(llm "${2:-llm}")") == "$1" ]]; }
with_key() { printf 'header = "x-api-key: %s"\n' "$api_key" | req "${1:-llm}" /v1/chat/completions "${chat[@]}"; }
with_key_is() { [[ $(status "$(with_key "${2:-llm}")") == "$1" ]]; }
secrets() { for a in app1 app2; do $k get secret -n upgrade-test "$a-oidc" -o jsonpath='{.data}'; echo; done; }
retry 60 req gw /.well-known/openid-configuration -f -o /dev/null </dev/null >/dev/null 2>&1 || fail "the issuer never answered through the Gateway"

step "on 0.8.3: alice logs in through app1 with offline_access"
r=$(req gw "/authorize?client_id=$(secret_field upgrade-test app1-oidc client_id)&redirect_uri=https%3A%2F%2Fapp1.upgrade.test%2Fcb&response_type=code&scope=openid%20email%20offline_access&state=s1&nonce=n1" </dev/null)
[[ $(status "$r") == 302 ]] || fail "authorize: $(head -1 <<<"$r")"
up=$(location "$r"); binding=$(cookies "$r")
[[ $up == http://oidc-upstream.portus.svc:8080/* ]] || fail "authorize did not go to the upstream: $up"
r=$(req up "$up" </dev/null); back=$(location "$r")
r=$(printf 'header = "Cookie: %s"\n' "$binding" | req gw "${back#https://login.upgrade.test}")
[[ $(status "$r") == 302 ]] || fail "callback: $(head -1 <<<"$r") $(body "$r" | redact)"
session=$(cookies "$r"); app=$(location "$r")
[[ $app == https://app1.upgrade.test/cb?*state=s1* && -n $session ]] || fail "callback went to $(redact <<<"$app"), session cookie set: ${session:+yes}"
r=$({ user app1; printf 'data = "grant_type=authorization_code&code=%s&redirect_uri=https%%3A%%2F%%2Fapp1.upgrade.test%%2Fcb"\n' "$(code_of "$app")"; } | req gw /token)
[[ $(status "$r") == 200 ]] || fail "code exchange: $(head -1 <<<"$r") $(body "$r" | redact)"
rt=$(body "$r" | json refresh_token)
[[ -n $rt ]] || fail "no refresh token"
echo "logged in: upstream login, session cookie ${session%%=*}, refresh token from /token"
secrets >"$WORK/secrets.before"
echo "OIDCClient Secrets recorded: $(wc -c <"$WORK/secrets.before") bytes"

step "on 0.8.3: a ledger key, and the AIRoutes with requireApiKey: true"
r=$(printf 'header = "Authorization: Bearer %s"\n' "$(secret_field $NS portus-portus-gateway-ledger-admin token)" \
  | req ledger /v1/keys -H 'content-type: application/json' -d '{"tenant":"upgrade","name":"upgrade-test"}')
[[ $(status "$r") == 200 || $(status "$r") == 201 ]] || fail "creating a ledger key: $(head -1 <<<"$r") $(body "$r" | redact)"
api_key=$(body "$r" | json key)
[[ -n $api_key ]] || fail "the ledger answered without a key: $(body "$r" | redact)"
retry 60 llm_is 401 llm || fail "AIRoute llm did not refuse a request without credentials"
retry 30 llm_is 401 unmigrated || fail "AIRoute unmigrated did not refuse a request without credentials"
echo "AIRoutes llm and unmigrated, no credentials -> 401"
retry 30 with_key_is 200 || fail "AIRoute llm refused the ledger key on 0.8.3: $(head -1 <<<"$(with_key)")"
echo "AIRoute llm with the ledger key -> 200"

# Asks AIRoute llm without credentials twice a second, from inside the
# browser pod, until /tmp/probe-stop exists (at most 15 minutes). Prints one
# status per request; stops at the first 200.
probe_start() {
  $k exec -n $NS browser -- rm -f /tmp/probe-stop
  # Not $k: its request timeout would end the exec after 30 s.
  kubectl exec -n $NS browser -- sh -c "i=0; while [ ! -f /tmp/probe-stop ] && [ \$i -lt 1800 ]; do
      c=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 --resolve llm.upgrade.test:80:$GW http://llm.upgrade.test/v1/chat/completions \
        -H 'content-type: application/json' -d '{\"model\":\"m\",\"messages\":[]}'); echo \"\$(date +%s) \$c\"
      [ \"\$c\" = 200 ] && exit 1; i=\$((i + 1)); sleep 0.5; done" >"$WORK/probe.log" 2>&1 &
  probe=$!
  echo "probe on AIRoute llm started"
}

# The Migration procedure of docs/deployment.md, steps 1 to 5, to this
# checkout. $SKIP names an AIRoute that step 3 leaves out.
migrate() {
  step "migration step 1: the controller to 0 replicas"
  $k scale deploy -n $NS -l app.kubernetes.io/component=controller --replicas=0 >/dev/null
  $k wait pod -n $NS -l app.kubernetes.io/component=controller --for=delete --timeout=120s >/dev/null
  echo "controller pods: $($k get pods -n $NS -l app.kubernetes.io/component=controller -o name | wc -l)"

  step "migration step 3 (listed before step 2, which prunes the field): AIRoutes with requireApiKey: true"
  $k get airoutes -A -o jsonpath='{range .items[?(@.spec.requireApiKey==true)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' >"$WORK/require-api-key.txt"
  cat "$WORK/require-api-key.txt"
  grep -qx upgrade-test/llm "$WORK/require-api-key.txt" || fail "the finder did not list upgrade-test/llm"

  step "migration step 2: the new AIRoute CRD from the chart"
  helm template portus $CHART --show-only templates/crds/airoute.yaml | $k apply --server-side --force-conflicts -f -
  [[ -z $($k get airoute -n upgrade-test llm -o jsonpath='{.spec.requireApiKey}') ]] || fail "requireApiKey still served after the new CRD"

  step "migration step 3: auth.apiKeys on each listed AIRoute${SKIP:+ but $SKIP, left as an operator who skipped this step}"
  while IFS=/ read -r ns name; do
    [[ $ns/$name == "$SKIP" ]] && continue
    $k patch airoute -n "$ns" "$name" --type merge -p '{"spec":{"auth":{"apiKeys":{}}}}'
  done <"$WORK/require-api-key.txt"

  step "migration step 4: MCP AIRoutes with auth.jwt and no tools source"
  $k get airoutes -A -o json | jq -r '.items[] | select(.spec.auth.jwt != null) | select([.spec.auth.jwt | has("toolsByGroup", "toolsClaim", "tools")] | any | not) | "\(.metadata.namespace)/\(.metadata.name)"' >"$WORK/no-tools.txt"
  echo "listed: $(wc -l <"$WORK/no-tools.txt") (this cluster has none)"
  [[ ! -s $WORK/no-tools.txt ]] || fail "unexpected AIRoutes without a tools source: $(cat "$WORK/no-tools.txt")"

  step "the data plane while the controller is down"
  r=$(llm); echo "AIRoute llm, no credentials -> $(status "$r")"
  [[ $(status "$r") == 401 ]] || fail "AIRoute llm answered $(status "$r") without credentials while the controller was down"
  r=$(with_key); echo "AIRoute llm, the ledger key -> $(status "$r")"
  [[ $(status "$r") == 200 ]] || fail "the data plane lost its config while the controller was down: $(head -1 <<<"$r")"

  step "migration step 5: helm upgrade to this checkout ($TAG)"
  helm upgrade portus $CHART -n $NS "${VALUES[@]}" "${LOCAL[@]}" --wait --timeout 5m >/dev/null
  helm list -n $NS -o json | python3 -c "import sys, json; [print(r['name'], r['chart'], 'revision', r['revision'], r['status']) for r in json.load(sys.stdin)]"
  DP=$($k get deploy -n upgrade-test -l gateway.portus.dev/name=login -o name)
  retry 60 bash -c "$k get -n upgrade-test $DP -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -q ':$TAG\$'" || fail "the Gateway's dataplane was not moved to $TAG"
  $k rollout status -n upgrade-test "$DP" --timeout=180s >/dev/null
  $k rollout status -n $NS deploy -l app.kubernetes.io/component=idp --timeout=180s >/dev/null
  $k rollout status -n $NS deploy -l app.kubernetes.io/component=controller --timeout=180s >/dev/null
}
images() {
  $k get pods -n $NS -o custom-columns=POD:.metadata.name,IMAGE:.spec.containers[0].image,RESTARTS:.status.containerStatuses[0].restartCount --no-headers | awk '!/browser|oidc-upstream/'
  $k get pods -n upgrade-test -o custom-columns=POD:.metadata.name,IMAGE:.spec.containers[0].image --no-headers | awk '!/echo/'
}

# Stops the probe and fails unless it ran from before $migration_started
# until now without a 200.
probe_check() {
  probe_until=$(date +%s)
  $k exec -n $NS browser -- touch /tmp/probe-stop
  wait "$probe" || fail "the probe saw AIRoute llm answer 200 without credentials: $(tail -3 "$WORK/probe.log")"
  probe=
  echo "probe on AIRoute llm, no credentials, from before the first step to now: $(wc -l <"$WORK/probe.log") requests over $(( $(tail -1 "$WORK/probe.log" | cut -d' ' -f1) - $(head -1 "$WORK/probe.log" | cut -d' ' -f1) )) s, by status: $(cut -d' ' -f2 "$WORK/probe.log" | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}')"
  awk '$2 == 200 {exit 1}' "$WORK/probe.log" || fail "the probe log holds a 200"
  (( $(head -1 "$WORK/probe.log" | cut -d' ' -f1) <= migration_started && $(tail -1 "$WORK/probe.log" | cut -d' ' -f1) >= probe_until - 3 )) \
    || fail "the probe did not cover the migration (it ran $(head -1 "$WORK/probe.log" | cut -d' ' -f1)..$(tail -1 "$WORK/probe.log" | cut -d' ' -f1), the migration $migration_started..$probe_until)"
}
# On 0.8.3 after going back ($1 says how): the session from before the
# upgrade gets a code for app1, the code a refresh token, and that refreshes.
login_083() {
  retry 60 req gw /.well-known/openid-configuration -f -o /dev/null </dev/null >/dev/null 2>&1 || fail "the issuer never answered on 0.8.3 after $1"
  r=$(printf 'header = "Cookie: %s"\n' "$session" \
    | req gw "/authorize?client_id=$(secret_field upgrade-test app1-oidc client_id)&redirect_uri=https%3A%2F%2Fapp1.upgrade.test%2Fcb&response_type=code&scope=openid%20email%20offline_access&state=s3&nonce=n3")
  app=$(location "$r")
  [[ $(status "$r") == 302 && $app == https://app1.upgrade.test/cb?*code=*state=s3* ]] || fail "authorize on 0.8.3 after $1 went to $(redact <<<"$app"): $(head -1 <<<"$r")"
  r=$({ user app1; printf 'data = "grant_type=authorization_code&code=%s&redirect_uri=https%%3A%%2F%%2Fapp1.upgrade.test%%2Fcb"\n' "$(code_of "$app")"; } | req gw /token)
  [[ $(status "$r") == 200 ]] || fail "code exchange on 0.8.3 after $1: $(head -1 <<<"$r") $(body "$r" | redact)"
  r=$({ user app1; printf 'data = "grant_type=refresh_token&refresh_token=%s"\n' "$(body "$r" | json refresh_token)"; } | req gw /token)
  [[ $(status "$r") == 200 ]] || fail "refresh on 0.8.3 after $1: $(head -1 <<<"$r") $(body "$r" | redact)"
}

probe_start
migration_started=$(date +%s)
SKIP=$([[ ${MODE:-} == go-back ]] || echo upgrade-test/unmigrated)
migrate
images
retry 60 req gw /.well-known/openid-configuration -f -o /dev/null </dev/null >/dev/null 2>&1 || fail "the issuer never answered after the upgrade"

if [[ ${MODE:-} == go-back ]]; then
  step "going back to 0.8.3: the bash block under \"Going back to 0.8.3\" in docs/deployment.md, run as it is"
  awk '/^\*\*Going back to 0.8.3\.\*\*/ {on=1} on && /^```bash$/ {getline; while ($0 != "```") {print; getline}; exit}' ../../docs/deployment.md >"$WORK/go-back.sh"
  [[ -s $WORK/go-back.sh ]] || fail "no Going back block in docs/deployment.md"
  sed 's/^/  | /' "$WORK/go-back.sh"
  printf 'idp: {enabled: true}\naiGateway: {enabled: true}\ndataplane: {service: {type: ClusterIP}, replicasPerGateway: 1}\n' >"$WORK/my-values.yaml"
  (cd "$WORK" && CHART=oci://ghcr.io/portus-gateway/charts/portus-gateway bash -euo pipefail go-back.sh)
  echo "api-keys.txt: $(paste -sd ' ' "$WORK/api-keys.txt")"
  retry 60 bash -c "$k get -n upgrade-test $DP -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -q ':0.8.3\$'" || fail "the Gateway's dataplane did not go back to 0.8.3"
  $k rollout status -n upgrade-test "$DP" --timeout=180s >/dev/null
  $k rollout status -n $NS deploy -l app.kubernetes.io/component=controller --timeout=180s >/dev/null
  $k rollout status -n $NS deploy -l app.kubernetes.io/component=idp --timeout=180s >/dev/null
  helm history portus -n $NS --max 1 -o json | python3 -c "import sys, json; [print('revision', r['revision'], r['chart'], r['status'], r.get('description') or '') for r in json.load(sys.stdin)]"
  images

  step "on 0.8.3 after going back"
  for route in llm unmigrated; do
    retry 60 llm_is 401 $route || fail "AIRoute $route answers $(status "$(llm $route)") without credentials after going back"
    retry 30 with_key_is 200 $route || fail "AIRoute $route refused the ledger key after going back: $(head -1 <<<"$(with_key $route)")"
    echo "AIRoute $route: requireApiKey=$($k get airoute -n upgrade-test $route -o jsonpath='{.spec.requireApiKey}'); no credentials -> 401, the ledger key -> 200"
  done
  $k wait -n upgrade-test oidcclient/app1 oidcclient/app2 agent/triage --for=condition=Accepted --timeout=60s >/dev/null
  login_083 "going back"
  echo "0.8.3 portus-idp on the upgraded database: OIDCClients and Agent Accepted; the session from before the upgrade -> code -> /token 200 -> refresh 200"

  step "upgrade again, with the migration"
  SKIP=
  migrate
  images
  probe_check

  step "the CRDs are the release's again"
  manifest=$(helm get manifest portus -n $NS)
  for crd in identityproviders oidcclients agents airoutes; do
    line=$($k get crd "$crd.portus-gateway.dev" -o jsonpath='release={.metadata.annotations.meta\.helm\.sh/release-name}/{.metadata.annotations.meta\.helm\.sh/release-namespace} managed-by={.metadata.labels.app\.kubernetes\.io/managed-by} {range .spec.versions[*]}{.name}:storage={.storage} {end}storedVersions={.status.storedVersions}')
    in_release=$(awk -v n="  name: $crd.portus-gateway.dev" '$0 == n {c++} END {print c + 0}' <<<"$manifest")
    echo "$crd: $line in-release-manifest=$in_release"
    [[ $line == "release=portus/portus managed-by=Helm v1beta1:storage=true"* && $in_release == 1 ]] || fail "$crd is not managed by the release, or does not store v1beta1"
  done
  retry 60 llm_is 401 llm || fail "AIRoute llm open after the second upgrade"
  retry 30 with_key_is 200 llm || fail "AIRoute llm refused the ledger key after the second upgrade"
  echo "AIRoute llm: no credentials -> 401, the ledger key -> 200"
  echo
  echo "PASS (go-back): 0.8.3 -> $TAG -> 0.8.3 by docs/deployment.md -> $TAG, no answer without credentials throughout; 0.8.3 logged in and refreshed on the upgraded database; the CRDs are the release's again"
  exit 0
fi

step "(a) OIDCClient Secrets unchanged"
secrets >"$WORK/secrets.after"
cmp "$WORK/secrets.before" "$WORK/secrets.after" || fail "an OIDCClient Secret changed"
echo "app1-oidc, app2-oidc: identical ($(wc -c <"$WORK/secrets.after") bytes)"

step "(b) the refresh token from 0.8.3 refreshes"
r=$({ user app1; printf 'data = "grant_type=refresh_token&refresh_token=%s"\n' "$rt"; } | req gw /token)
[[ $(status "$r") == 200 ]] || fail "refresh: $(head -1 <<<"$r") $(body "$r" | redact)"
[[ -n $(body "$r" | json refresh_token) && -n $(body "$r" | json access_token) ]] || fail "refresh answer lacks tokens: $(body "$r" | redact)"
echo "/token refresh_token -> 200, new access and refresh tokens"

step "(c) app2 logs in through the 0.8.3 issuer session, without the upstream"
r=$(printf 'header = "Cookie: %s"\n' "$session" \
  | req gw "/authorize?client_id=$(secret_field upgrade-test app2-oidc client_id)&redirect_uri=https%3A%2F%2Fapp2.upgrade.test%2Fcb&response_type=code&scope=openid%20email&state=s2&nonce=n2")
app=$(location "$r")
[[ $(status "$r") == 302 && $app == https://app2.upgrade.test/cb?*code=*state=s2* ]] || fail "authorize for app2 went to $(redact <<<"$app") (an upstream login, or a refusal): $(head -1 <<<"$r")"
echo "/authorize app2 with the session cookie -> 302 straight to app2 with a code"
r=$({ user app2; printf 'data = "grant_type=authorization_code&code=%s&redirect_uri=https%%3A%%2F%%2Fapp2.upgrade.test%%2Fcb"\n' "$(code_of "$app")"; } | req gw /token)
[[ $(status "$r") == 200 ]] || fail "app2 code exchange: $(head -1 <<<"$r") $(body "$r" | redact)"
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
agent=$($k get agents.v1beta1.portus-gateway.dev -n upgrade-test triage -o jsonpath='{.apiVersion} {.status.agentID} Accepted={.status.conditions[?(@.type=="Accepted")].status} tools={.spec.tools}')
echo "Agent triage, made on 0.8.3: $agent"
[[ $agent == "portus-gateway.dev/v1beta1 $agent_id Accepted=True tools=[\"github.read*\"]" ]] || fail "Agent triage after the upgrade: $agent"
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

step "(e) the AIRoutes"
r=$(with_key)
[[ $(status "$r") == 200 ]] || fail "AIRoute llm refused the ledger key after the upgrade: $(head -1 <<<"$r") $(body "$r" | redact | head -3)"
echo "AIRoute llm (migrated), the ledger key -> 200"
probe_check
echo "spec of unmigrated after the upgrade: $($k get airoute -n upgrade-test unmigrated -o jsonpath='{.spec}')"
retry 60 llm_is 200 unmigrated || fail "AIRoute unmigrated did not open after the upgrade: $(head -1 <<<"$(llm unmigrated)")"
r=$(llm unmigrated)
grep -q '^Hostname: echo-' <<<"$(body "$r")" || fail "the answer did not come from the echo backend: $(body "$r" | head -3)"
echo "AIRoute unmigrated (step 3 skipped), no credentials -> $(status "$r") from the echo backend: open, as D-11 accepts"

step "(f) helm rollback to 0.8.3 (revision 1)"
set +e
helm rollback portus 1 -n $NS --wait --timeout 3m >"$WORK/rollback.log" 2>&1
rollback=$?
set -e
echo "helm rollback exit status $rollback:"
sed 's/ && /\n  \&\& /g' "$WORK/rollback.log"
((rollback != 0)) || fail "helm rollback to 0.8.3 succeeded; docs/deployment.md says it fails"
helm history portus -n $NS -o json | python3 -c "import sys, json; [print('revision', r['revision'], r['chart'], r['status'], (r.get('description') or '')[:100]) for r in json.load(sys.stdin)]"
retry 60 bash -c "$k get -n upgrade-test $DP -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -q ':0.8.3\$'" || fail "the Gateway's dataplane did not go back to 0.8.3"
$k rollout status -n upgrade-test "$DP" --timeout=180s >/dev/null
$k rollout status -n $NS deploy -l app.kubernetes.io/component=controller --timeout=180s >/dev/null
images
for crd in identityproviders oidcclients agents airoutes; do
  echo "$crd: $($k get crd "$crd.portus-gateway.dev" -o jsonpath='{range .spec.versions[*]}{.name}:storage={.storage} {end}storedVersions={.status.storedVersions}') requireApiKey in schema: $($k get crd "$crd.portus-gateway.dev" -o yaml | grep -c 'requireApiKey:' || true)"
done
echo "spec of llm after the rollback: $($k get airoute -n upgrade-test llm -o jsonpath='{.spec}')"
retry 60 llm_is 200 llm || fail "AIRoute llm did not open after the failed rollback: $(head -1 <<<"$(llm)")"
echo "AIRoute llm (migrated), no credentials -> 200: the failed rollback put back the 0.8.3 workloads and AIRoute CRD, which prune auth.apiKeys"

step "(f) recovering from the failed rollback: requireApiKey back, then 0.8.3 with the new IdP CRDs kept"
while IFS=/ read -r ns name; do
  $k patch airoute -n "$ns" "$name" --type merge -p '{"spec":{"requireApiKey":true}}'
done <"$WORK/require-api-key.txt"
retry 60 llm_is 401 llm || fail "AIRoute llm still open with requireApiKey: true"
retry 30 llm_is 401 unmigrated || fail "AIRoute unmigrated still open with requireApiKey: true"
retry 30 with_key_is 200 || fail "AIRoute llm refused the ledger key on 0.8.3 after the rollback"
echo "AIRoutes llm and unmigrated, no credentials -> 401; llm with the ledger key -> 200"
helm upgrade portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.8.3 -n $NS "${VALUES[@]}" --set crds.install=false --wait --timeout 5m >/dev/null
helm history portus -n $NS --max 1 -o json | python3 -c "import sys, json; [print('revision', r['revision'], r['chart'], r['status'], r.get('description') or '') for r in json.load(sys.stdin)]"
for crd in identityproviders oidcclients agents; do
  echo "$crd: $($k get crd "$crd.portus-gateway.dev" -o jsonpath='{range .spec.versions[*]}{.name}:storage={.storage} {end}')"
done
$k wait -n upgrade-test oidcclient/app1 oidcclient/app2 oidcclient/app3 agent/triage --for=condition=Accepted --timeout=60s >/dev/null
login_083 "the rollback"
echo "0.8.3 portus-idp on the upgraded database: OIDCClients and Agent Accepted; the session from before the upgrade -> code -> /token 200 -> refresh 200"

echo
echo "PASS: 0.8.3 -> $TAG kept the OIDCClient Secrets, the session, the refresh token and the Agent; the IdP kinds are v1beta1 with v1alpha1 still served; the migrated AIRoute never answered without credentials; helm rollback fails as documented and the documented recovery works"
