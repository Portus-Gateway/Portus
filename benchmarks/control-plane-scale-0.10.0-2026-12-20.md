# Control plane at scale: Portus 0.10.0, 2026-12-20

Portus 0.10.0 release images (`deploy/docker/Dockerfile.*`, release profile, built from `1fd5374`'s
tree), one k3d node (k3s v1.36.4) on a 16 vCPU / 61 GiB arm64 host (Neoverse-V3), 1-minute load
below 6 throughout (recorded per step in the raw log). Chart as `make deploy`: two controller
replicas (one leader), one data plane replica per Gateway, ClusterIP Services. Controller CPU and
memory are `kubectl top` every 5 s, both controller pods summed (the standby reads 1 m / 3 Mi).

## Setup: 5,000 routes on 50 Gateways

49 Gateways `bench/gw-01…49` (one HTTP listener each) and 5,000 HTTPRoutes in `bench-static`, each
with its own hostname, spread round-robin over them, all to one echo Service (generator below).
The 50th Gateway is `bench/portus` (`deploy/bench/portus.yaml`, its catch-all route deleted), on
which the propagation probe runs.

| Step | Result |
|---|---|
| `kubectl apply --server-side` of 49 Gateways + 5,000 HTTPRoutes | 20.7 s |
| All 49 Gateways `Programmed` with 5,000 `attachedRoutes`, from the start of the apply | **32.2 s** |
| `static-4997` (the last route, on `gw-49`) answers 200 through its Gateway, from the start of the apply | 36.4 s (first try) |
| Controller during the apply and 30 s after | peak 4,627 m CPU, mean 1,555 m; memory mean 64 Mi, peak **109 Mi** |
| Controller restarts | 0 |

## Route propagation with 5,000 routes present, quiet vs under unrelated churn

`make bench-probe BENCH_ROUTES=200 GATEWAYS=bench/portus` (gateway-api-bench `probe`: creates 200
routes one at a time on `bench/portus`, times each from create to its first 200). Rounds
interleaved quiet / churn / quiet / churn. Churn (`churn.sh` below) runs from 20 s before the probe
to its end: 100 ConfigMaps and 100 Secrets in namespace `churn` patched in turn (1,787 and 1,779
patches in the two churn rounds) and a 20-pod Deployment rolled every 30 s; nothing references
them.

| Round | Errors | Per route p50 | p99 | max | Run (200 routes) | Controller CPU mean / peak | Controller memory peak |
|---|---|---|---|---|---|---|---|
| 1 quiet | 281 (all on route 0, see below) | 108 ms | 160 ms | 1,563 ms (route 0) | 23.5 s | 397 m / 610 m | 112 Mi |
| 1 churn | 0 | 114 ms | 127 ms | 131 ms | 22.6 s | 487 m / 636 m | 106 Mi |
| 2 quiet | 0 | 108 ms | 123 ms | 127 ms | 21.9 s | 470 m / 606 m | 107 Mi |
| 2 churn | 0 | 114 ms | 126 ms | 126 ms | 22.6 s | 466 m / 634 m | 102 Mi |

p50/p99 are over routes 1–199. Round 1's 281 errors are all `unexpected status code: 500` on
route 0 for its first 1.5 s, the first route the probe ever made on this cluster; routes 1–199 of
that round and every route of the later rounds had none. Unrelated churn adds about 6 ms to the
median and nothing to the tail.

## Route scale (pilot-load): did not reach 5,000

`make bench-route-scale BENCH_SCALE_NAMESPACES=10 BENCH_SCALE_ROUTES=500 BENCH_SCALE_SECONDS=300`
(5,000 simulated pods + HTTPRoutes on `bench/portus`, churned). In 300 s pilot-load started only
353 of the 5,000 applications (namespace 1 of 10): its own client-side throttling (`Waited before
sending request … client-side throttling`), not Portus. Controller over the run: CPU mean 226 m,
peak 1,003 m; memory peak 112 Mi. The 5,000-route figures above come from the static set instead.

## Reproduce

```bash
make k3d-up K3D_CLUSTER=…; make deploy bench-backend bench-tools-image   # release images: make build
kubectl apply -f deploy/bench/portus.yaml && kubectl delete httproute -n bench portus
python3 gen.py static.yaml && kubectl apply --server-side -f static.yaml
make bench-probe BENCH_ROUTES=200 GATEWAYS=bench/portus                # quiet
./churn.sh /tmp/stop & sleep 20; make bench-probe BENCH_ROUTES=200 GATEWAYS=bench/portus; touch /tmp/stop
```

`gen.py`:

```python
# Writes the 49 extra Gateways (bench/gw-01..49) and 5,000 HTTPRoutes spread over them.
import sys
out = open(sys.argv[1], "w")
docs = []
for g in range(1, 50):
    docs.append(f"""apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: gw-{g:02d}, namespace: bench}}
spec:
  gatewayClassName: portus-gateway
  listeners:
    - {{name: http, protocol: HTTP, port: 80, allowedRoutes: {{namespaces: {{from: All}}}}}}""")
for r in range(5000):
    g = r % 49 + 1
    docs.append(f"""apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{name: static-{r:04d}, namespace: bench-static}}
spec:
  parentRefs: [{{name: gw-{g:02d}, namespace: bench}}]
  hostnames: [static-{r:04d}.bench.test]
  rules:
    - backendRefs: [{{name: echo, namespace: bench, port: 80}}]""")
docs.append("""apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata: {name: static-to-echo, namespace: bench}
spec:
  from: [{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: bench-static}]
  to: [{group: "", kind: Service, name: echo}]""")
out.write("apiVersion: v1\nkind: Namespace\nmetadata: {name: bench-static}\n---\n" + "\n---\n".join(docs) + "\n")
```

`churn.sh`:

```bash
#!/usr/bin/env bash
# Unrelated churn: 100 ConfigMaps and 100 Secrets patched in turn, and a
# 20-pod Deployment rolled every 30 s, in namespace churn, until $1 exists.
k="kubectl --request-timeout=20s"
$k create ns churn >/dev/null 2>&1
$k create deployment churn -n churn --image=registry.k8s.io/pause:3.10 --replicas=20 >/dev/null 2>&1
for i in $(seq 1 100); do $k create configmap cm-$i -n churn --from-literal=v=0 >/dev/null 2>&1; $k create secret generic s-$i -n churn --from-literal=v=0 >/dev/null 2>&1; done
n=0; last=$(date +%s)
while [ ! -f "$1" ]; do
  n=$((n + 1)); i=$((n % 100 + 1))
  $k patch configmap cm-$i -n churn --type merge -p "{\"data\":{\"v\":\"$n\"}}" >/dev/null 2>&1
  $k patch secret s-$i -n churn --type merge -p "{\"stringData\":{\"v\":\"$n\"}}" >/dev/null 2>&1
  if (( $(date +%s) - last >= 30 )); then $k rollout restart deployment churn -n churn >/dev/null 2>&1; last=$(date +%s); fi
done
echo "churn: $n ConfigMap+Secret patches"
```
