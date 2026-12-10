# Portus 0.5.0 vs agentgateway v1.8.1 on an AWS c7a.8xlarge (2026-12-09)

**Current README and site numbers.** Portus is the released 0.5.0 chart and images; agentgateway is v1.8.1 from its
chart, with its log level at `warn`. The previous record, Portus 0.2.12 vs agentgateway v1.5.0 on the same instance
type, is `head-to-head-aws-2026-10-06.md`.

Box: AWS `c7a.8xlarge` spot in eu-west-1b: 32 vCPUs (AMD EPYC 9R14, Zen 4, one thread per core), 61 GiB, Ubuntu 24.04,
Docker CE, a single-node k3d cluster (k3s v1.36.4) on a Docker network with MTU 65000, Gateway API v1.7.0 CRDs. Same
backend pods for both gateways (5 `hyper-server`, 5 fortio echo), fortio 1.69.5 in-cluster with one pod per rung
(`-httpbufferkb 2048` for payloads, 2-CPU request), 10 s per rung, unlimited rate. Portus: 3 pods × 2-CPU request, no
limit; agentgateway: 3 pods, no limit. CPU and memory of the proxy pods from `kubectl top` every 5 s
(`deploy/bench/sample-top.py`); memory per pod is the 3-pod peak divided by 3. Raw logs: `results/aws-c7a8xl-2026-12-09/`
(git-ignored).

**Like for like.** At its default `info` level agentgateway writes one access log line per request; Portus logs none.
The first three rounds ran agentgateway at its default; the published comparison uses two later rounds with
`AgentgatewayParameters.spec.logging.level: warn` (checked: 0 request log lines after 10,000 requests), now the setting
in `deploy/bench/agentgateway.yaml`. Portus rounds 1–3 ran in the same session; a Portus check round an hour later, on
the same box, landed within 1.2 % on every rung from 16 connections up (256 connections: 227,472 vs the 226,043
median; 1 KB download 135,024 vs 133,403), so the box did not drift. The default-logging numbers are in the appendix.

**Summary.**
- Portus leads every request-path rung: +27–32 % from 32 to 256 connections, +37–71 % from 1 to 16 connections, with a
  lower p99 at 64 connections and up (2.98 vs 3.83 ms at 256).
- At a fixed 50,000 QPS Portus uses 3.4 cores to agentgateway's 6.1 (1.8×); at 100,000 QPS 7.1 cores, while
  agentgateway tops out at 97,500 QPS on 10.9 cores (1.6× the CPU per request).
- Payloads: Portus leads by 11–22 % at 1 KB and 16 KB and by 1–10 % at 128 KiB. At 1 MiB the two are level on upload
  and TLS; agentgateway is ahead on plain-HTTP (8 %) and HTTP/2 (4 %) downloads.
- agentgateway uses less memory: peak per pod 57–154 Mi against Portus's 133–173 Mi.
- Portus 0.4.0 and 0.5.0 are within 1 % of each other (section below). Portus 0.5.0 is within 1.2 % of 0.2.12 in
  October; agentgateway v1.8.1 at `warn` is 2–6 % above v1.5.0 in October.
- Every request in every round returned `200`.

## Traffic (bare `GET /`, connections ladder)

| Connections | Portus r1 / r2 / r3 | median | agentgateway r1 / r2 | median | Portus lead | p99 ms Portus / agentgateway |
|---|---|---|---|---|---|---|
| 1 | 14,838 / 14,871 / 14,834 | **14,838** | 9,315 / 9,389 | 9,352 | +59 % | 0.65 / 0.61 |
| 2 | 29,027 / 29,281 / 29,517 | **29,281** | 17,259 / 16,995 | 17,127 | +71 % | 0.99 / 0.57 |
| 4 | 50,693 / 50,454 / 51,179 | **50,693** | 31,703 / 33,362 | 32,533 | +56 % | 0.65 / 0.99 |
| 8 | 63,246 / 61,616 / 62,888 | **62,888** | 47,945 / 43,590 | 45,767 | +37 % | 0.96 / 0.99 |
| 16 | 101,704 / 100,068 / 101,501 | **101,501** | 73,781 / 73,971 | 73,876 | +37 % | 0.99 / 0.99 |
| 32 | 146,009 / 145,761 / 145,787 | **145,787** | 110,549 / 110,470 | 110,509 | +32 % | 0.99 / 0.99 |
| 64 | 171,177 / 170,294 / 171,097 | **171,097** | 135,480 / 134,861 | 135,171 | +27 % | 1.01 / 1.65 |
| 128 | 198,591 / 198,770 / 198,607 | **198,607** | 155,472 / 156,419 | 155,946 | +27 % | 1.95 / 2.26 |
| 256 | 225,832 / 226,043 / 226,380 | **226,043** | 171,861 / 171,897 | 171,879 | +32 % | 2.98 / 3.83 |

## Fixed 30,000 QPS, 64 connections, 30 s

| Connections | Portus r1 / r2 / r3 | median | agentgateway r1 / r2 | median | Portus lead | p99 ms Portus / agentgateway |
|---|---|---|---|---|---|---|
| 64 | 29,998 / 29,997 / 29,998 | 29,998 | 29,997 / 29,998 | 29,997 | +0 % | 0.99 / 0.97 |

## Download (fortio echo, 64 connections)

| Size | Portus r1 / r2 / r3 | median | agentgateway r1 / r2 | median | Portus lead | p99 ms Portus / agentgateway |
|---|---|---|---|---|---|---|
| 1 KB | 133,403 / 132,854 / 134,437 | **133,403** | 110,049 / 110,381 | 110,215 | +21 % | 1.92 / 1.92 |
| 16 KB | 107,528 / 106,901 / 107,515 | **107,515** | 93,347 / 92,890 | 93,118 | +15 % | 2.15 / 1.99 |
| 128 KiB | 59,785 / 59,598 / 59,584 | **59,598** | 57,516 / 57,931 | 57,723 | +3 % | 3.57 / 2.99 |
| 1 MiB | 12,764 / 12,961 / 13,194 | 12,961 | 14,040 / 14,033 | **14,037** | −8 % | 13.17 / 11.60 |

## Upload (POST echoed, 64 connections)

| Size | Portus r1 / r2 / r3 | median | agentgateway r1 / r2 | median | Portus lead | p99 ms Portus / agentgateway |
|---|---|---|---|---|---|---|
| 1 KB | 121,348 / 122,621 / 123,118 | **122,621** | 103,496 / 102,717 | 103,107 | +19 % | 2.04 / 1.97 |
| 16 KB | 68,061 / 66,699 / 67,243 | **67,243** | 60,063 / 59,524 | 59,793 | +12 % | 3.84 / 3.74 |
| 128 KiB | 25,827 / 25,745 / 25,848 | **25,827** | 25,589 / 25,581 | 25,585 | +1 % | 10.12 / 8.07 |
| 1 MiB | 16,247 / 16,061 / 16,247 | 16,247 | 16,316 / 16,348 | **16,332** | −1 % | 15.57 / 12.48 |

## HTTPS download (64 connections)

| Size | Portus r1 / r2 / r3 | median | agentgateway r1 / r2 | median | Portus lead | p99 ms Portus / agentgateway |
|---|---|---|---|---|---|---|
| 1 KB | 128,193 / 128,882 / 129,105 | **128,882** | 105,472 / 105,510 | 105,491 | +22 % | 1.92 / 1.94 |
| 16 KB | 101,830 / 101,055 / 102,220 | **101,830** | 86,335 / 86,983 | 86,659 | +18 % | 2.21 / 2.12 |
| 128 KiB | 51,046 / 50,923 / 51,133 | **51,046** | 46,129 / 46,934 | 46,532 | +10 % | 3.79 / 3.77 |
| 1 MiB | 11,246 / 11,306 / 11,453 | 11,306 | 11,242 / 11,329 | 11,286 | +0 % | 14.57 / 13.73 |

## HTTP/2 (h2c) download (64 connections)

| Size | Portus r1 / r2 / r3 | median | agentgateway r1 / r2 | median | Portus lead | p99 ms Portus / agentgateway |
|---|---|---|---|---|---|---|
| 1 KB | 90,848 / 90,234 / 90,211 | **90,234** | 79,064 / 78,814 | 78,939 | +14 % | 2.87 / 2.88 |
| 16 KB | 74,670 / 74,566 / 74,764 | **74,670** | 67,620 / 67,404 | 67,512 | +11 % | 3.09 / 3.01 |
| 128 KiB | 31,943 / 32,254 / 32,600 | **32,254** | 31,833 / 31,812 | 31,823 | +1 % | 5.98 / 5.73 |
| 1 MiB | 6,911 / 6,945 / 7,057 | 6,945 | 7,213 / 7,196 | **7,204** | −4 % | 24.98 / 24.13 |

## Proxy CPU and memory per suite

| Suite | CPU cores, Portus (r1 / r2 / r3) | CPU cores, agentgateway (r1 / r2) | Peak Mi per pod, Portus | Peak Mi per pod, agentgateway |
|---|---|---|---|---|
| traffic-fortio | 3.0 / 3.0 / 4.5 (med 3.0) | 3.4 / 5.5 (med 4.5) | 82 / 144 / 165 (med 144) | 54 / 181 (med 117) |
| latency-fortio | 6.6 / 4.8 / 6.4 (med 6.4) | 9.0 / 8.8 (med 8.9) | 117 / 137 / 133 (med 133) | 54 / 60 (med 57) |
| download | 3.5 / 4.3 / 4.6 (med 4.3) | 6.3 / 6.0 (med 6.1) | 148 / 141 / 150 (med 148) | 113 / 101 (med 107) |
| upload | 8.0 / 6.6 / 7.0 (med 7.0) | 8.1 / 9.1 (med 8.6) | 160 / 147 / 174 (med 160) | 143 / 143 (med 143) |
| https | 6.8 / 6.3 / 6.9 (med 6.8) | 7.6 / 8.3 (med 7.9) | 175 / 161 / 171 (med 171) | 146 / 143 (med 145) |
| h2 | 7.3 / 7.5 / 7.4 (med 7.4) | 8.7 / 8.6 (med 8.7) | 175 / 173 / 171 (med 173) | 146 / 163 (med 154) |

The suite CPU figures are means over a whole ladder of different loads, read through `kubectl top`'s trailing
window; the fixed-rate runs below are the cleaner efficiency measure.

## CPU per request at a fixed rate

fortio `GET /` at a fixed rate, 64 connections, 60 s, 60 s of idle before each run, three interleaved rounds (Portus
first in rounds 1 and 3). `kubectl top` (summed over the 3 proxy pods) read four times, 30–51 s into each run. The
first one or two readings often still show the previous state (1,858 m at the start of a Portus run that settled at
3,401 m), so the figure is the last reading, at steady state.

| Run | Portus readings, m (r1 / r2 / r3) | steady | agentgateway readings, m (r1 / r2 / r3) | steady |
|---|---|---|---|---|
| 50,000 QPS | 2245 2245 3323 **3323** / 2515 2515 3402 **3402** / 1858 3401 3401 **3407** | **3,402 m** | 5291 6072 6072 **6078** / 6093 6093 6093 **6089** / 6093 6093 6097 **6097** | 6,089 m |
| 100,000 QPS | 7127 7127 7128 **7128** / 5053 7087 7087 **7087** / 4508 7143 7143 **7149** | **7,128 m** | 5420 10587 10587 **10928** / 10959 10959 10924 **10924** / 10909 10909 10929 **10929** | 10,928 m |

| Target | Portus achieved, CPU per request | agentgateway achieved, CPU per request | Ratio |
|---|---|---|---|
| 50,000 QPS | 49,998, **68 µs** | 49,998, 122 µs | 1.8× |
| 100,000 QPS | 99,812–99,845, **71 µs** | 97,403–97,518 (its ceiling here), 112 µs | 1.6× |

p99 0.99 ms for both at both rates; every request `200`.

## Portus 0.4.0 vs 0.5.0

Published charts on the same box, switched with `helm upgrade` (0 controller restarts), five passes in ABBA order
(0.4.0, 0.5.0, 0.5.0, 0.4.0, 0.4.0; stopped there with no difference in sight). QPS:

| Rung | 0.4.0 passes | 0.5.0 passes | 0.4.0 median | 0.5.0 median | Δ |
|---|---|---|---|---|---|
| 64 connections | 172,431 / 170,182 / 169,855 | 173,066 / 170,215 | 170,182 | 171,641 | +0.9 % |
| 128 connections | 199,518 / 200,311 / 198,750 | 200,064 / 199,107 | 199,518 | 199,586 | +0.0 % |
| 256 connections | 227,141 / 226,377 / 226,648 | 227,281 / 226,406 | 226,648 | 226,844 | +0.1 % |
| Download 1 KB | 135,283 / 134,948 / 132,878 | 135,143 / 134,427 | 134,948 | 134,785 | −0.1 % |
| Download 1 MiB | 13,025 / 12,909 / 13,015 | 13,073 / 13,167 | 13,015 | 13,120 | +0.8 % |
| HTTP/2 1 KB | 90,663 / 90,742 / 90,699 | 90,285 / 90,022 | 90,699 | 90,154 | −0.6 % |

Pod memory after each pass: 0.4.0 125–148 Mi, 0.5.0 128–150 Mi. A 2–3 % drop measured on a 16-vCPU Coder workspace the
same day does not reproduce here; that box runs within ±2 % at best and is CPU-bound everywhere.

## Appendix: agentgateway at its default log level

Three rounds interleaved with the Portus rounds above, agentgateway at `info` (one access log line per request).

| Rung | agentgateway r1 / r2 / r3 | median | vs `warn` |
|---|---|---|---|
| 64 connections | 119,718 / 119,932 / 118,859 | 119,718 | −11 % |
| 128 connections | 140,484 / 139,492 / 140,592 | 140,484 | −10 % |
| 256 connections | 156,089 / 155,735 / 150,373 | 155,735 | −9 % |
| Download 1 KB | 98,886 / 98,249 / 99,122 | 98,886 | −10 % |
| Download 1 MiB | 13,636 / 13,712 / 13,778 | 13,712 | −2 % |
| HTTPS 1 KB | 93,789 / 94,350 / 94,972 | 94,350 | −11 % |
| HTTP/2 1 KB | 71,799 / 72,419 / 72,314 | 72,314 | −8 % |

At a fixed 50,000 QPS (one round): 7,606 m steady, against 6,089 m at `warn`, so the access log costs about 1.5 cores
at that rate; at a 100,000 QPS target it reached 91,739 QPS on 10,320 m. These numbers are also why agentgateway v1.8.1
first looked 6–7 % slower than v1.5.0 in October; at `warn` it is 2–6 % faster.
