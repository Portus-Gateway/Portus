#!/usr/bin/env bash
# docs/idp-quickstart.md made executable: the page's commands (mock upstream
# path), in the page's order, on a new k3d cluster portus-quickstart. Then a
# scripted browser (curl and a cookie jar) logs in to Grafana through the mock
# upstream and opens whoami with the same issuer session, which must not
# visit the upstream again. Exits non-zero on any failure.
#
#   deploy/examples/idp-sso/check.sh                 # the released chart, as the page installs it
#   PORTUS_TAG=dev-123 deploy/examples/idp-sso/check.sh
#       # this checkout's chart with portus-gateway/{controller,dataplane,idp}:dev-123,
#       # built from this checkout (deploy/docker/Dockerfile.*), imported into the cluster
#
# Needs docker, k3d, kubectl, helm, openssl, curl, python3, and host ports 80
# and 443 free. Refuses to start if the cluster portus-quickstart, or sso.key,
# sso.crt, ca.key or ca.crt here, already exist: they are yours, from following the page by
# hand. Deletes the cluster it created at exit unless KEEP=1. On a failure it
# prints the logs of whoami (with oauth2-proxy), Grafana, portus-idp and the
# Gateway's dataplane, and the sso namespace's pods and endpoints, first.
set -euo pipefail
SELF=$(basename "$0")
cd "$(dirname "$0")"
PAGE=../../../docs/idp-quickstart.md
CLUSTER=portus-quickstart
if k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
  echo "FAIL: a cluster $CLUSTER exists already; check.sh needs a new one. Delete it first: k3d cluster delete $CLUSTER"
  exit 1
fi
for f in sso.key sso.crt ca.key ca.crt; do
  [[ ! -e $f ]] || { echo "FAIL: $PWD/$f exists already (from following the page by hand?); move or delete it first"; exit 1; }
done
WORK=$(mktemp -d)
# k3d makes its cluster the current kubectl context: keep that out of the caller's kubeconfig.
export KUBECONFIG=$WORK/kubeconfig
started=$(date +%s)
created=0
diagnose() {
  local k="kubectl --request-timeout=20s"
  echo; echo "== diagnostics"
  $k get pods,endpointslices -n sso -o wide || true
  for d in sso/whoami sso/grafana portus/portus-portus-gateway-idp; do
    echo "-- logs deployment/${d#*/} (${d%/*})"
    $k logs -n "${d%/*}" "deployment/${d#*/}" --tail=60 --all-containers || true
  done
  echo "-- logs dataplane (sso)"
  $k logs -n sso -l gateway.portus.dev/name=sso --tail=100 --prefix || true
}
cleanup() {
  local status=$?
  rm -f sso.key sso.crt sso.csr sso.ext ca.key ca.crt ca.srl
  if ((created)); then
    ((status == 0)) || diagnose
    if [[ ${KEEP:-} == 1 ]]; then
      echo "KEEP=1: cluster $CLUSTER left running (kubectl --context k3d-$CLUSTER)"
      k3d kubeconfig merge "$CLUSTER" --kubeconfig-switch-context=false -o "$HOME/.kube/config" >/dev/null \
        || echo "WARN: could not add k3d-$CLUSTER to ~/.kube/config: k3d kubeconfig merge $CLUSTER"
    else
      timeout 120 k3d cluster delete portus-quickstart >/dev/null \
        || echo "WARN: deleting cluster $CLUSTER failed; delete it yourself: k3d cluster delete $CLUSTER"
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
elapsed() { echo "$(( $(date +%s) - started )) s"; }

step "the page's commands appear below, in the page's order"
python3 - "$PAGE" "$SELF" <<'PY'
# Every command in the page's ```sh blocks (except under "Option B", the
# reader's own upstream; "Clean up", which the EXIT trap does; and the clone)
# must be contained in a line of this script, in order. Continuation lines
# are joined on both sides.
import re, sys
def logical(lines):
    out, cur = [], ""
    for l in lines:
        cur += l.strip()
        if cur.endswith("\\"):
            cur = cur[:-1] + " "
            continue
        if cur and not cur.startswith("#"):
            out.append(re.sub(r"\s+", " ", cur))
        cur = ""
    return out
page, script = open(sys.argv[1]).read().splitlines(), open(sys.argv[2]).read().splitlines()
cmds, block, skip = [], None, False
for l in page:
    if block is None and re.match(r"#{1,3} ", l):
        skip = l.startswith(("### Option B", "## Clean up"))
    if block is None and l.strip() == "```sh":
        block = []
    elif block is not None and l.strip() == "```":
        if not skip:
            cmds += [c for c in logical(block) if not c.startswith("git clone")]
        block = None
    elif block is not None:
        block.append(l)
lines, at = logical(script), 0
for c in cmds:
    hit = next((i for i in range(at, len(lines)) if c in lines[i]), None)
    if hit is None:
        sys.exit(f"FAIL: the page's command is not in check.sh after line {at}: {c}")
    at = hit + 1
print(f"{len(cmds)} page commands found in check.sh, in order")
PY

step "1. Create a cluster"
created=1
k3d cluster create portus-quickstart --image rancher/k3s:v1.36.4-k3s1 -p "80:80@loadbalancer" -p "443:443@loadbalancer" --k3s-arg "--disable=traefik@server:0" --wait --timeout 180s
kubectl apply --server-side --request-timeout=60s -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml | tail -1

step "2. Install Portus with the identity provider"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=sso.localhost CA" -keyout ca.key -out ca.crt
openssl req -newkey rsa:2048 -nodes -subj "/CN=sso.localhost" -keyout sso.key -out sso.csr
printf 'subjectAltName=DNS:*.sso.localhost\n' > sso.ext
openssl x509 -req -in sso.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile sso.ext -out sso.crt
kubectl create namespace portus
kubectl create secret generic sso-ca -n portus --from-file=ca.crt=ca.crt
if [[ -z ${PORTUS_TAG:-} ]]; then
  helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.11.1 --namespace portus --set idp.enabled=true --set idp.upstream.caSecret=sso-ca --wait
else
  timeout 300 k3d image import -c "$CLUSTER" portus-gateway/controller:"$PORTUS_TAG" portus-gateway/dataplane:"$PORTUS_TAG" portus-gateway/idp:"$PORTUS_TAG"
  helm install portus ../../helm --namespace portus --set idp.enabled=true --set idp.upstream.caSecret=sso-ca --wait \
    $(for c in controller dataplane idp; do echo "--set $c.image.repository=portus-gateway/$c --set $c.image.tag=$PORTUS_TAG --set $c.image.pullPolicy=Never"; done)
fi
kubectl get pods -n portus

step "3. Make the Gateway"
kubectl apply -f gateway.yaml
kubectl create secret tls sso-tls -n sso --cert sso.crt --key sso.key
kubectl create configmap sso-ca -n sso --from-file=ca.crt=ca.crt
kubectl apply -f cluster-dns.yaml
kubectl rollout restart deployment coredns -n kube-system
kubectl rollout status deployment coredns -n kube-system --timeout=120s
kubectl wait gateway sso -n sso --for=condition=Programmed --timeout=180s
kubectl wait pods -n sso -l gateway.portus.dev/name=sso --for=condition=Ready --timeout=180s
code=$(retry 30 curl -sk --max-time 10 https://login.sso.localhost/ -o /dev/null -w '%{http_code}\n' | tail -1) || true  # asserted below
echo "$code"
[[ $code == 404 ]] || fail "the Gateway answered $code on https://login.sso.localhost/, want 404"

step "4. Option A: the mock upstream"
kubectl apply -f mock-upstream/
kubectl rollout status deployment mock-upstream -n portus --timeout=120s

step "5. Create the IdentityProvider"
kubectl apply -f identityprovider.yaml
kubectl wait identityprovider login -n portus --for=condition=Programmed --timeout=120s
kubectl get identityprovider -n portus
kubectl get identityprovider login -n portus -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}{"\n"}{end}'
for i in $(seq 15); do curl -skf --max-time 10 https://login.sso.localhost/.well-known/openid-configuration && break; sleep 2; done >"$WORK/discovery"
[[ -s $WORK/discovery ]] || fail "no discovery document at https://login.sso.localhost/.well-known/openid-configuration"
head -c 120 "$WORK/discovery"; echo " ..."

step "6. Register Grafana"
openssl rand -hex 16 | tr -d '\n' | kubectl create secret generic grafana-admin -n sso --from-file=password=/dev/stdin
kubectl apply -f grafana.yaml
kubectl wait oidcclient grafana -n sso --for=condition=Accepted --timeout=60s
kubectl get oidcclient -n sso
kubectl describe secret grafana-oidc -n sso | tail -6
kubectl rollout status deployment grafana -n sso --timeout=300s

step "7. Register whoami behind oauth2-proxy"
openssl rand -hex 16 | tr -d '\n' | kubectl create secret generic oauth2-proxy -n sso --from-file=cookie-secret=/dev/stdin
kubectl apply -f whoami.yaml
kubectl wait oidcclient whoami -n sso --for=condition=Accepted --timeout=60s
kubectl rollout status deployment whoami -n sso --timeout=300s

step "8. Log in: the browser (curl with a cookie jar)"
JAR=$WORK/cookies BODY=$WORK/body
# GET $1 and follow redirects by hand, keeping cookies; prints each hop and
# leaves the last URL in $last and the hosts visited in $hosts.
browse() {
  local url=$1 out code hop
  hosts=""
  for hop in $(seq 15); do
    out=$(curl -sk --max-time 15 -b "$JAR" -c "$JAR" -o "$BODY" -w '%{http_code} %{redirect_url}' "$url") || fail "GET $url: curl exit $?"
    code=${out%% *}
    echo "  $code ${url%%\?*}"
    hosts+=" $(sed 's|^[a-z]*://\([^/:]*\).*|\1|' <<<"$url")"
    last=$url
    [[ $code == 30? ]] || return 0
    url=${out#* }
    [[ $url == http* ]] || fail "redirect without a Location from $last"
  done
  fail "more than 15 redirects from $1"
}
upstream_logins() { tr ' ' '\n' <<<"$hosts" | { grep -c '^mock\.sso\.localhost$' || true; }; }

echo "Grafana: https://grafana.sso.localhost, Sign in with Portus"
browse https://grafana.sso.localhost/login/generic_oauth
grafana_upstream=$(upstream_logins)
[[ $grafana_upstream == 1 ]] || fail "the Grafana login visited the upstream $grafana_upstream times, want 1"
user=$(curl -sk --max-time 15 -b "$JAR" https://grafana.sso.localhost/api/user) || fail "GET /api/user: curl exit $?"
echo "  /api/user: $user"
python3 -c 'import json,sys; u=json.loads(sys.argv[1]); sys.exit(0 if (u.get("login"), u.get("email")) == ("alice", "alice@example.com") else 1)' "$user" \
  || fail "Grafana is not signed in as alice"
role=$(curl -sk --max-time 15 -b "$JAR" https://grafana.sso.localhost/api/user/orgs) || fail "GET /api/user/orgs: curl exit $?"
echo "  /api/user/orgs: $role"
[[ $role == *'"role":"Editor"'* ]] || fail "alice (group staff) is not an Editor in Grafana"

echo "whoami: https://whoami.sso.localhost, no second upstream login"
browse https://whoami.sso.localhost/
whoami_upstream=$(upstream_logins)
[[ $whoami_upstream == 0 ]] || fail "whoami visited the upstream $whoami_upstream times, want 0 (single sign-on)"
[[ $last == https://whoami.sso.localhost/ ]] || fail "whoami ended at $last"
grep -qi '^X-Forwarded-Email: alice@example.com' "$BODY" || fail "whoami does not see alice's email: $(head -c 300 "$BODY")"
grep -qi '^X-Forwarded-Groups: staff' "$BODY" || fail "whoami does not see alice's group staff: $(head -c 300 "$BODY")"
sed -n 's/^\(X-Forwarded-[A-Za-z-]*:\)/  \1/p' "$BODY"

echo
echo "PASS: Grafana and whoami signed in as alice with one upstream login (Grafana $grafana_upstream, whoami $whoami_upstream), in $(elapsed)"
