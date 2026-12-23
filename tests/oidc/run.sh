#!/usr/bin/env bash
# The OpenID Connect conformance run against an IdentityProvider on k3d.
# Needs: Portus installed with idp.enabled, the conformance suite's source
# (OIDF_SRC, for its plan runner) and docker. Plans: Basic OP, Config OP,
# RP-Initiated Logout OP and Back-Channel Logout OP.
set -euo pipefail
cd "$(dirname "$0")"
OIDF_SRC=${OIDF_SRC:?path to a checkout of gitlab.com/openid/conformance-suite}
NET=k3d-portus-local
WORK=$(mktemp -d)
mkdir -p "$WORK/results"

# Mock upstream OpenID provider: signs in as alice without a login page.
docker rm -f oidc-upstream >/dev/null 2>&1 || true
docker run -d --name oidc-upstream --network "$NET" --network-alias oidc-upstream.portus.svc -e JSON_CONFIG="$(cat mock-upstream.json)" ghcr.io/navikt/mock-oauth2-server:2.1.10 >/dev/null
UPSTREAM_IP=$(docker inspect oidc-upstream -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}")
LOGIN_IP=$(docker inspect k3d-portus-local-server-0 -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}")
export LOGIN_IP

# The Gateway's certificate: self-signed (the suite does not check it).
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=login.oidc.test -addext subjectAltName=DNS:login.oidc.test \
  -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null
kubectl apply -f fixtures.yaml >/dev/null
kubectl create secret tls login-tls -n oidc-test --cert "$WORK/tls.crt" --key "$WORK/tls.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# portus-idp resolves the upstream's name on the k3d network: a *.svc name,
# since portus-idp calls plain http upstreams only inside the cluster.
IDP=$(kubectl get deploy -n portus -l app.kubernetes.io/component=idp -o name)
kubectl patch -n portus "$IDP" --type merge -p "{\"spec\":{\"template\":{\"spec\":{\"hostAliases\":[{\"ip\":\"$UPSTREAM_IP\",\"hostnames\":[\"oidc-upstream.portus.svc\"]}]}}}}" >/dev/null
kubectl rollout status -n portus "$IDP" --timeout=120s >/dev/null

kubectl wait -n portus identityprovider/login --for=condition=Programmed --timeout=120s >/dev/null
for c in suite suite2 suite-post suite-bcl; do kubectl wait -n oidc-test oidcclient/$c --for=condition=Accepted --timeout=60s >/dev/null; done
kubectl wait -n oidc-test gateway/login --for=condition=Programmed --timeout=180s >/dev/null

# The suite reaches the Gateway on the node: a NodePort onto its data plane.
SELECTOR=$(kubectl get svc -n oidc-test -l gateway.networking.k8s.io/gateway-name=login -o jsonpath='{.items[0].spec.selector}')
kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata: {name: login-nodeport, namespace: oidc-test}
spec:
  type: NodePort
  selector: $SELECTOR
  ports: [{name: https, port: 443, targetPort: 443, nodePort: 30443}]
YAML

python3 suite-config.py > "$WORK/config.json"
python3 suite-config.py suite-bcl > "$WORK/config-bcl.json"
docker compose -p oidf -f compose.yaml up -d >/dev/null
until curl -skf https://localhost.emobix.co.uk:8443/api/runner/available >/dev/null 2>&1; do sleep 3; done

# Logout tokens for suite-bcl go to an in-cluster relay (http to a .svc host is
# allowed) that forwards them to the suite's nginx: the suite's certificate is
# self-signed, and portus-idp trusts only public roots.
# A Pod's hostAliases cannot change: a re-run (the suite's address may differ) replaces it.
kubectl delete pod -n oidc-test oidf-backchannel --ignore-not-found >/dev/null
SUITE_IP=$(docker inspect oidf-nginx-1 -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}")
kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: oidf-backchannel, namespace: oidc-test}
data:
  default.conf: |
    server {
      listen 8080;
      location / {
        proxy_pass https://localhost.emobix.co.uk:8443;
        proxy_set_header Host localhost.emobix.co.uk:8443;
        proxy_ssl_server_name on;
      }
    }
---
apiVersion: v1
kind: Pod
metadata: {name: oidf-backchannel, namespace: oidc-test, labels: {app: oidf-backchannel}}
spec:
  hostAliases: [{ip: "$SUITE_IP", hostnames: [localhost.emobix.co.uk]}]
  containers:
    - name: nginx
      image: nginx:1.27-alpine
      ports: [{containerPort: 8080}]
      volumeMounts: [{name: conf, mountPath: /etc/nginx/conf.d}]
  volumes: [{name: conf, configMap: {name: oidf-backchannel}}]
---
apiVersion: v1
kind: Service
metadata: {name: oidf-backchannel, namespace: oidc-test}
spec:
  selector: {app: oidf-backchannel}
  ports: [{port: 80, targetPort: 8080}]
YAML
kubectl wait -n oidc-test pod/oidf-backchannel --for=condition=Ready --timeout=120s >/dev/null

docker run --rm --network "$NET" -v "$OIDF_SRC/scripts:/scripts:ro" -v "$WORK:/work" -v "$PWD:/oidc:ro" \
  -e CONFORMANCE_SERVER=https://localhost.emobix.co.uk:8443/ -e CONFORMANCE_SERVER_MTLS=https://localhost.emobix.co.uk:8444/ \
  -e CONFORMANCE_DEV_MODE=1 python:3.12-slim sh -c "pip install -q httpx pyparsing 2>/dev/null && cd /scripts && python run-test-plan.py --export-dir /work/results --expected-failures-file /oidc/expected-warnings.json --expected-skips-file /oidc/expected-skips.json \
    'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]' /work/config.json \
    'oidcc-config-certification-test-plan' /work/config.json \
    'oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]' /work/config.json \
    'oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]' /work/config-bcl.json" | tee "$WORK/run.log" || status=$?
echo "results: $WORK"
exit "${status:-0}"
