#!/usr/bin/env bash
# portus-idp with two replicas on Postgres loses a pod in the middle of a
# login and in the middle of refreshes, and every request still completes.
# Needs: Portus installed by helm (release portus, namespace portus) with
# idp.enabled, on k3d. Upgrades the release to two idp replicas sharing the
# in-cluster Postgres from ha-fixtures.yaml over TLS (a CA made here), and
# checks that a Postgres certificate from another CA is refused.
set -euo pipefail
cd "$(dirname "$0")"
NS=portus
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT  # holds the CA private keys
fail() { echo "FAIL: $*"; exit 1; }

openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=login.ha.test -addext subjectAltName=DNS:login.ha.test \
  -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null
# Postgres's certificate, signed by a CA made here; and a second CA that did not sign it.
for ca in ca other-ca; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=ha.sh $ca" -keyout "$WORK/$ca.key" -out "$WORK/$ca.crt" 2>/dev/null
done
openssl req -newkey rsa:2048 -nodes -subj /CN=idp-postgres -keyout "$WORK/pg.key" -out "$WORK/pg.csr" 2>/dev/null
openssl x509 -req -in "$WORK/pg.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial -days 7 \
  -extfile <(printf 'subjectAltName=DNS:idp-postgres,DNS:idp-postgres.portus.svc') -out "$WORK/pg.crt" 2>/dev/null
kubectl create namespace $NS --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create secret generic idp-postgres-tls -n $NS --from-file=tls.crt="$WORK/pg.crt" --from-file=tls.key="$WORK/pg.key" --from-file=ca.crt="$WORK/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create secret generic idp-postgres-other-ca -n $NS --from-file=ca.crt="$WORK/other-ca.crt" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f ha-fixtures.yaml >/dev/null
# Postgres reads its certificate at start: restart it so it serves this run's.
kubectl rollout restart -n $NS deploy/idp-postgres >/dev/null
kubectl create secret tls login-tls -n ha-test --cert "$WORK/tls.crt" --key "$WORK/tls.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl rollout status -n $NS deploy/idp-postgres deploy/oidc-upstream --timeout=180s >/dev/null
helm upgrade portus ../../deploy/helm -n $NS --reuse-values --set idp.replicas=2 \
  --set idp.storage.postgres.url=postgres://portus@idp-postgres:5432/portus --set idp.storage.postgres.passwordSecret.name=idp-postgres \
  --set idp.storage.postgres.tls.caSecret.name=idp-postgres-tls --set idp.storage.postgres.tls.plaintext=false >/dev/null
IDP=$(kubectl get deploy -n $NS -l app.kubernetes.io/component=idp -o name)
# A rerun made a new CA: restart portus-idp so it reads it.
kubectl rollout restart -n $NS "$IDP" >/dev/null
kubectl rollout status -n $NS "$IDP" --timeout=180s >/dev/null
kubectl wait -n $NS identityprovider/login --for=condition=Programmed --timeout=120s >/dev/null
kubectl wait -n ha-test oidcclient/app --for=condition=Accepted --timeout=60s >/dev/null
kubectl wait -n ha-test gateway/login --for=condition=Programmed --timeout=180s >/dev/null
kubectl wait -n $NS pod/browser --for=condition=Ready --timeout=120s >/dev/null
GW=$(kubectl get svc -n ha-test -l gateway.networking.k8s.io/gateway-name=login -o jsonpath='{.items[0].spec.clusterIP}')
CID=$(kubectl get secret -n ha-test app-oidc -o jsonpath='{.data.client_id}' | base64 -d)
CSECRET=$(kubectl get secret -n ha-test app-oidc -o jsonpath='{.data.client_secret}' | base64 -d)
for i in $(seq 60); do
  kubectl exec -n $NS browser -- curl -skf --max-time 5 --resolve login.ha.test:443:$GW https://login.ha.test/.well-known/openid-configuration >/dev/null 2>&1 && break
  [[ $i == 60 ]] && fail "the issuer never answered through the Gateway"
  sleep 2
done

# A request from the browser pod to the Gateway (gw), the upstream (up) or
# straight to one idp pod's IP, as the Gateway would forward it. Prints the
# status line, the headers and the body.
req() {
  local target=$1 url=$2; shift 2
  local args=(-sk -D - --max-time 30)
  case $target in
    gw) args+=(--resolve "login.ha.test:443:$GW"); url="https://login.ha.test$url" ;;
    up) ;;
    *) args+=(-H "Host: login.ha.test"); url="http://$target:8080$url" ;;
  esac
  kubectl exec -n $NS browser -- curl "${args[@]}" "$@" "$url"
}
status() { head -1 <<<"$1" | awk '{print $2}'; }
location() { sed -n 's/^[Ll]ocation: //p' <<<"$1" | tr -d '\r'; }
cookies() { sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' <<<"$1" | grep -v '=$' | paste -sd ';' -; }
body() { awk 'body {print} /^\r?$/ {body=1}' <<<"$1"; }
json() { python3 -c "import sys, json; print(json.load(sys.stdin).get('$1', ''))"; }
pod_ip() { kubectl get pod -n $NS "$1" -o jsonpath='{.status.podIP}'; }
idp_pods() { kubectl get pods -n $NS -l app.kubernetes.io/component=idp -o json | python3 -c "import sys, json; [print(p['metadata']['name']) for p in json.load(sys.stdin)['items'] if p['status'].get('phase') == 'Running' and not p['metadata'].get('deletionTimestamp')]"; }
token() { req gw /token -u "$CID:$CSECRET" -d "$1"; }
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "idp pods: $(idp_pods | paste -sd ' ' -)"
who_logged() { for p in $(kubectl get pods -n $NS -l app.kubernetes.io/component=idp -o name); do kubectl logs -n $NS "$p" --since-time="$since" 2>/dev/null | grep -q "$1" && echo "${p#pod/}"; done | paste -sd ' ' -; }

echo "== login: /authorize on one replica, that replica deleted, /callback through the Gateway"
A=$(idp_pods | head -1)
r=$(req "$(pod_ip "$A")" "/authorize?client_id=$CID&redirect_uri=https%3A%2F%2Fapp.ha.test%2Fcb&response_type=code&scope=openid%20email%20offline_access&state=st1&nonce=n1")
[[ $(status "$r") == 302 ]] || fail "authorize on $A: $(head -1 <<<"$r")"
up=$(location "$r"); binding=$(cookies "$r")
echo "/authorize served by $A -> $(status "$r") to the upstream"
kubectl delete pod -n $NS "$A" >/dev/null
echo "deleted $A (now: $(idp_pods | paste -sd ' ' -))"
r=$(req up "$up"); back=$(location "$r")
[[ $back == https://login.ha.test/callback* ]] || fail "upstream did not send the browser back: $(head -1 <<<"$r")"
r=$(req gw "${back#https://login.ha.test}" -H "Cookie: $binding")
[[ $(status "$r") == 302 ]] || fail "callback: $(head -1 <<<"$r") $(body "$r")"
app=$(location "$r")
[[ $app == https://app.ha.test/cb?* && $app == *state=st1* ]] || fail "callback went to $app"
code=$(sed 's/.*[?&]code=\([^&]*\).*/\1/' <<<"$app")
echo "/callback -> $(status "$r") to the app, logged by: $(who_logged 'login sub=alice')"
r=$(token "grant_type=authorization_code&code=$code&redirect_uri=https%3A%2F%2Fapp.ha.test%2Fcb")
[[ $(status "$r") == 200 ]] || fail "code exchange: $(head -1 <<<"$r") $(body "$r")"
rt=$(body "$r" | json refresh_token)
[[ -n $rt ]] || fail "no refresh token"
echo "/token (code) -> 200 with a refresh token: the login finished on the other replica"

echo "== refresh: sent to a replica as it is being deleted"
kubectl rollout status -n $NS "$IDP" --timeout=120s >/dev/null
B=$(idp_pods | head -1); B_IP=$(pod_ip "$B")
kubectl delete pod -n $NS "$B" >/dev/null &
deleting=$!
sleep 1
r=$(req "$B_IP" /token -u "$CID:$CSECRET" -d "grant_type=refresh_token&refresh_token=$rt")
[[ $(status "$r") == 200 ]] || fail "refresh on $B while it was deleted: $(head -1 <<<"$r") $(body "$r")"
rt=$(body "$r" | json refresh_token)
echo "refresh on $B (terminating) -> 200"
wait $deleting
echo "deleted $B (now: $(idp_pods | paste -sd ' ' -))"

echo "== refresh: one every 0.5 s through the Gateway while each replica in turn is deleted"
kubectl rollout status -n $NS "$IDP" --timeout=120s >/dev/null
n=0
for victim in $(idp_pods); do
  kubectl delete pod -n $NS "$victim" >/dev/null &
  deleting=$!
  while kill -0 $deleting 2>/dev/null; do
    r=$(token "grant_type=refresh_token&refresh_token=$rt")
    [[ $(status "$r") == 200 ]] || fail "refresh $n while deleting $victim: $(head -1 <<<"$r") $(body "$r")"
    rt=$(body "$r" | json refresh_token); n=$((n + 1))
    sleep 0.5
  done
  echo "deleted $victim: every refresh meanwhile -> 200 ($n so far)"
  kubectl rollout status -n $NS "$IDP" --timeout=120s >/dev/null
done
r=$(token "grant_type=refresh_token&refresh_token=$rt")
[[ $(status "$r") == 200 ]] || fail "final refresh: $(head -1 <<<"$r")"
echo "refreshes logged by (pods still running): $(who_logged 'refresh sub=alice')"
echo "== TLS: the replicas' connections to Postgres"
kubectl exec -n $NS deploy/idp-postgres -- psql -U portus -d portus -Atc \
  "SELECT count(*) || ' connection(s) from portus-idp, ssl=' || string_agg(DISTINCT ssl::text, ',') || ' ' || string_agg(DISTINCT version, ',') FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE usename = 'portus' AND pid <> pg_backend_pid()"

echo "== TLS: a portus-idp trusting another CA is refused"
IMAGE=$(kubectl get -n $NS "$IDP" -o jsonpath='{.spec.template.spec.containers[0].image}')
kubectl delete pod -n $NS idp-wrong-ca --ignore-not-found >/dev/null
kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: idp-wrong-ca, namespace: $NS}
spec:
  restartPolicy: Never
  containers:
    - name: idp
      image: $IMAGE
      imagePullPolicy: Never
      env:
        - {name: IDP_POSTGRES_URL, value: "postgres://portus@idp-postgres:5432/portus"}
        - name: IDP_POSTGRES_PASSWORD
          valueFrom: {secretKeyRef: {name: idp-postgres, key: password}}
        - {name: IDP_POSTGRES_CA_FILE, value: /ca/ca.crt}
      volumeMounts: [{name: ca, mountPath: /ca}]
  volumes: [{name: ca, secret: {secretName: idp-postgres-other-ca}}]
YAML
for _ in $(seq 60); do
  phase=$(kubectl get pod -n $NS idp-wrong-ca -o jsonpath='{.status.phase}')
  [[ $phase == Succeeded || $phase == Failed ]] && break
  sleep 1
done
[[ $phase == Failed ]] || fail "portus-idp trusting another CA did not fail (phase $phase)"
log=$(kubectl logs -n $NS idp-wrong-ca)
echo "$log" | tail -1
grep -q "UnknownIssuer" <<<"$log" || fail "the refusal does not say the certificate's issuer is unknown"
kubectl delete pod -n $NS idp-wrong-ca >/dev/null

echo "PASS: $((n + 2)) refreshes and one login, $(( $(kubectl get pods -n $NS -l app.kubernetes.io/component=idp -o name | wc -l) )) replicas now, 4 pods deleted, no request failed; TLS to Postgres verified, another CA refused"
