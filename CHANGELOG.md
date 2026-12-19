# Changelog

All notable changes to Portus are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security
- **An MCP body could get a tool past the allow list.** The body scanner kept the first `method` and `params.name` and skipped keys with escapes, while servers decode escapes and most keep the last duplicate, and a JSON-RPC batch was not read at all. So `"method":"ping",…,"method":"tools/call"`, `"me\u0074hod"` and batches reached `tools/call` without the tool check, and `"name":"echo","name":"shell"` ran `shell` on a key allowed only `echo`. A body with no Content-Length (optional in HTTP/2) was not scanned at all, so its tool went unchecked, and a federated route forwarded `initialize`, `tools/list` and notification bodies whole. Every MCP route, federated included, now scans any body not known to be empty and refuses with 400 and JSON-RPC error `-32600` a body that is an array, invalid or cut-off JSON, followed by anything but whitespace, has a key containing an escape, or repeats `method`, `id`, `params` or `params.name`. `params.name` is read at any size of `params` (it was lost past 64 KiB, refusing large legitimate calls on keys without `*`), and an `auth.jwt` route answers a `tools/call` without a readable name with 403 in words for a token. Present in every release with MCP routes.
- AI routes that match on the body read it before authentication, up to 8 MiB a request with no overall bound and no deadline, so unauthenticated clients could fill a data plane's memory. Held bodies now share a budget per pod (`dataplane.bodyBufferMiB`, default 256; past it 503 with `Retry-After`) and must be read within 10 s (408).
- **Each dataplane has its own client certificate, and the controller and ledger authorize calls against it.** Before, one certificate and key, which was also the controller's server key, was copied into every Gateway's namespace, and the controller served whichever Gateway a caller named: anyone who could read Secrets in one Gateway's namespace could stream any other Gateway's config (its TLS private keys, API keys, basic-auth hashes) and talk to the ledger. Now the controller signs a certificate per Gateway from the chart CA (URI SAN `spiffe://portus/ns/<namespace>/gateway/<name>`) and writes only that certificate, its key and the CA bundle next to the dataplane; the CA key and the server key stay in the release namespace. `StreamConfig` and `ReportApplied` for any Gateway but the certificate's are refused with `PermissionDenied`, and the ledger accepts only dataplane certificates. Present in 0.9.0 and earlier.
- **A dataplane can no longer use or report on another namespace's AI budgets.** Any dataplane could sync, declare and report usage for any AIUsagePolicy, so one tenant could spend or rewrite another's budget. The ledger now allows only the Gateway's own namespace plus the namespaces of AIRoutes attached to it, which the controller states in a signed grant sent with the config; anything else is `PermissionDenied`. Usage rows record the reporting Gateway (`node` is `<namespace>/<gateway>/<pod>`), and each row is checked on its own: a row for a host that is not one of the Gateway's AI routes, for a key the ledger does not have or has under another tenant, or refused by a budget outside its scope is dropped and counted (`ledger_records_out_of_scope_total`); the rest of the batch is stored. A Gateway can still put usage of a real key on its own routes. Present in 0.9.0 and earlier.
- A dataplane could overwrite or crowd out another Gateway's applied state by reusing its node id; applied state is now kept per (Gateway, node), at most 256 nodes per Gateway. Config streams end when their certificate expires, after 30 minutes ± 20 %, or when their Gateway is deleted. Idle connections can no longer stall the gRPC listeners (handshakes run after accept, 256 at once, `grpcTls.maxHandshakesPerAddress` per address, default 16); one client certificate may hold 1024 connections of 32 streams each; refused calls and failed handshakes are logged at most once per 10 s. The controller and ledger gRPC ports speak TLS 1.3 only.
- The config fingerprint changed between two compiles of the same state whenever a route carried two or more fixed headers (an AIProvider's host and credential, header modifiers), so unrelated events re-sent and re-applied the config on every data plane. Present in 0.9.0 and earlier.
- An imported API key (`POST /v1/keys` with `key`) must be at least 32 characters, with at least 128 bits of randomness; it was 16. Every data plane holds every key's SHA-256, so a guessable key could be found offline.
- **Breaking: an auth policy that does not resolve keeps its route closed.** A BasicAuthPolicy or APIKeyAuthPolicy whose Secret was missing, or was in another namespace without a ReferenceGrant, and a JWTAuthPolicy or ExtAuthPolicy whose spec was invalid, went `Accepted: False` and the route served every request without that check. The policy now stays on its target and the route refuses every request until it resolves (401; 500 for ExtAuthPolicy): Basic and API key policies report `ResolvedRefs: False` (reason `InvalidSecret` or `RefNotPermitted`), an invalid JWTAuthPolicy or ExtAuthPolicy `Accepted: False` (reason `Invalid`), each saying what to fix. Deleting the ReferenceGrant behind a cross-namespace auth Secret closes the route on the next compile. Only losing a conflict to an older policy of the same kind detaches one. Present in 0.9.0 and earlier.
- A Gateway-targeted policy with `sectionName` skipped routes attached to the whole Gateway, so they were served on that listener without it; a Gateway-targeted policy skipped routes attached through the Gateway's ListenerSets; and a route attached to two Gateways took policies from either Gateway on both. A Gateway policy now applies to the routes served on that Gateway, on the named listener when it has `sectionName`. Present in 0.9.0 and earlier.
- After a controller restart the first config could be compiled before the auth policies were read back, so a protected route was briefly served without authentication. The first compile now waits until every BasicAuthPolicy, APIKeyAuthPolicy, JWTAuthPolicy and ExtAuthPolicy in the cluster is in the controller's store; while one of those kinds has not listed, the controller logs a warning naming it every 30 s. Present in 0.9.0 and earlier.
- A deleted Secret could be put back into the controller's cache by the Gateway controller's Secret watch and keep authenticating requests until the next prune (up to two minutes). The Secret controller is now the only writer, and every removal, including prune, re-runs the Gateways and auth policies that name the Secret. Present in 0.9.0 and earlier.
- An APIKeyAuthPolicy whose Secret held an empty value accepted a request with an empty key header. An empty value is never a key; the policy's `ResolvedRefs` message names the skipped entries by their data key. Present in 0.9.0 and earlier.
- An APIKeyAuthPolicy or JWTAuthPolicy left out because a higher-precedence auth policy (BasicAuthPolicy, then APIKeyAuthPolicy) targets the same object, or a Gateway the route is served on, reported `Accepted: True`. It now reports `Accepted: False`, reason `Conflicted`, naming the policy that wins.
- An auth policy's `ResolvedRefs` now follows its Secret and the ReferenceGrants where its Secret or Service lives: creating the Secret or the grant sets it `True`, deleting either sets it `False`. Before, it kept the value from the policy's last change.
- JWT keys are held per (namespace of the object naming the issuer, issuer, JWKS URI). Before, the controller held one key set per issuer, so a JWTAuthPolicy or RequestFilter in any namespace that named the same issuer with its own `jwksUri` replaced the keys every other namespace's routes verified with. A Portus IdentityProvider's keys now serve only objects in its own namespace (and AIRoutes naming it by `identityProviderRef`); before, an IdentityProvider naming any issuer took over that issuer's keys in every namespace. Of two IdentityProviders naming one issuer, the oldest serves it and the other is `Accepted: False`, reason `Conflicted`, and its `idp-<name>` HTTPRoute is deleted; when the one serving goes or changes issuer, the other takes over at once. Present in 0.9.0 and earlier.
- The controller fetches a JWKS (or discovery document) only over https, or plain http to a `*.svc` / `*.svc.cluster.local` Service; reads at most 1 MiB; follows at most 3 redirects, each to https; and never connects to a link-local or cloud metadata address (`169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, `192.0.0.192`, `fd00:ec2::254`, `fd20:ce::254`, and these through IPv4-mapped, IPv4-compatible and NAT64 `64:ff9b::/96` and `64:ff9b:1::/48` addresses). AIProvider `credential.oauth2` token and discovery requests follow the same rules (no redirect followed, 64 KiB read, streamed). It holds at most 256 key sets, at most 32 for one namespace's objects; when all 256 are named, a namespace below its fair share takes the least recently fetched set of the namespace holding the most. Status shows only a fetch failure's class (`refused`, `timed out`, `HTTP 4xx`, `unreachable`, ...), not the URL or connect error, so status cannot be used to probe internal ports; the detail is in the controller's log. A failed fetch is retried after 10 s, doubling to five minutes.
- A JWK published with `use` other than `sig` (an encryption key) no longer verifies token signatures.
- A JWT surface with no audience accepted any token. JWTAuthPolicy and RequestFilter `jwt` `audiences`, and AIRoute `auth.jwt.audience`, are now required (by the CRD schema and by the controller), and the data plane refuses every token on a provider compiled without one.
- An AIRoute without `auth` was served open. It is now `Accepted: False`, reason `AuthRequired`, and not served; `auth: {none: {}}` serves a route open.

### Added
- CI (`.github/workflows/ci.yml`): `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` on every pull request and push to `main`. A release tag builds no image until it passes.
- Released images carry an SBOM and a provenance attestation, and each image's manifest list is signed with cosign (keyless, the release workflow's GitHub OIDC identity); `release.yml` shows the `cosign verify` command. The attestations sit in each image index as extra `unknown/unknown` platform entries (the way buildx stores them); container runtimes skip them, and they show in `docker buildx imagetools inspect` and on the GHCR package page.
- `portus_controller_compile_panics_total` on the controller's `/metrics`.
- Controller metrics `portus_controller_compiles_total`, `portus_controller_slice_sends_total{gateway}`, and `portus_controller_{secrets,configmaps}_cached` / `_referenced`.
- `docs/deployment.md` RBAC: every rule of the controller's role and the call that needs it.
- `docs/api-policy.md`: what an upgrade may change in the `portus-gateway.dev` kinds. Alpha may change; beta changes only additively or with conversion; a deprecated field lives one minor release; no upgrade may remove protection from a route. 0.10.0 is the last release that breaks a beta kind without conversion.
- A post-upgrade Job (`portus-controller migrate-storage`) rewrites every stored object of the multi-version Portus CRDs at `v1beta1` and trims each CRD's `status.storedVersions` to `["v1beta1"]`, so the next release can stop serving `v1alpha1`. An object it cannot rewrite fails the Job and the upgrade, is named in the Job's log, and keeps its CRD's `storedVersions`.
- A data plane keeps the last config it applied in a memory-backed emptyDir (`PORTUS_CONFIG_CACHE`, set by the provisioner). A container that restarts while the controller is unreachable or sends no config for 10 s, after an OOM kill for example, serves that config instead of crash-looping on the first-config timeout. A data plane the controller refuses (`PermissionDenied`, `Unauthenticated`) never serves it: without config from the controller it deletes the cache, drains and exits 1; with config from the controller it keeps serving it, stays Ready and retries (`proxy_watcher_errors_total{watcher="grpc_config_refused"}`). A config that cannot be cached removes the cache file. Configs up to 8 MiB encoded are cached (1,000 routes and 100 certificates take about 1 MiB); the emptyDir is limited to 20 MiB and counts against the pod's memory limit. A cache file that is too large, torn or corrupt is ignored and logged.
- `dataplane.drainDelaySeconds` (default 5): how long a dataplane pod keeps accepting after SIGTERM while unready. The pod's `terminationGracePeriodSeconds` follows it (the delay plus 30).
- `GatewayParameters` (`portus-gateway.dev/v1alpha1`) sizes and exposes each Gateway: replicas or a CPU HorizontalPodAutoscaler (min, max, target), resources, Service type, annotations, `loadBalancerClass`, `externalTrafficPolicy`, nodeSelector and tolerations. A Gateway's `infrastructure.parametersRef` overrides its GatewayClass's `parametersRef`, which overrides the chart's `dataplane.*` values, field by field; the chart's Service annotations always win. Placement and exposure (nodeSelector, tolerations, Service annotations, `loadBalancerClass`, `externalTrafficPolicy`) come only from the GatewayClass's parameters, and a Gateway may only narrow the class's Service type. A reference that does not resolve leaves the Gateway `Accepted: False`, reason `InvalidParameters` (and the GatewayClass, for its own reference) while its dataplane keeps serving with its last settings and address. A failed write of a Gateway's dataplane objects is reported as `Programmed: False`, reason `Invalid`. The controller needs `get/list/watch` on `gatewayparameters` and `create/patch/delete` on `horizontalpodautoscalers`, which the chart's ClusterRole now grants. See `docs/deployment.md` (Sizing and exposing each Gateway).
- A Gateway `spec.addresses` entry of type `IPAddress` with a value sets its Service's `loadBalancerIP` when the GatewayClass's GatewayParameters set `allowStaticAddresses: true`; the Gateway reports it once the load balancer does.
- Dataplane certificates are valid for `grpcTls.dataplaneCertValiditySeconds` (default 86400) and renewed with a third left. The controller, the ledger and the dataplanes re-read their certificate files every 10 s, so renewals and CA rotations need no restart; `ca.crt` may hold two CAs for a rotation with an overlap (steps in `docs/deployment.md`). Each exports `portus_cert_expiry_timestamp_seconds`.
- Prometheus Operator objects, off by default: `monitoring.serviceMonitor.enabled` installs ServiceMonitors for the controller, the ledger and portus-idp and a PodMonitor for every Gateway's dataplane pods; `monitoring.prometheusRule.enabled` installs alerts for a dataplane config stream down for 5 min, a dataplane behind its Gateway's config for 10 min, dropped ledger records, IdP refresh-token reuse and a certificate expiring within 7 days. The controller Service exposes port 8082 as `metrics`, and the controller's `/metrics` adds `portus_dataplanes_behind`.
- A watched kind whose CRD is not installed counts as listed and empty, logged once at start; before, the controller waited for it for ever and never compiled. A CRD installed later restarts the leader within 60 s to watch it; a CRD served at another version than the controller's keeps it not Ready, with an error naming the version needed.
- `PortusCertificateExpiringSoon` covers listener certificates (`proxy_tls_cert_expiry_seconds`) as well as gRPC certificates, and its value is the time left.
- A data plane reaches a new controller leader within 10 s of it becoming reachable: reconnect backoff is capped at 2 s (was 5 s) and a connect attempt at 5 s (was 10 s).
- JSON logs: every binary writes one JSON object per line when `LOG_FORMAT=json`, with the same keys (`timestamp`, `level`, `target`, `message`). The chart's `logFormat` (default `json`) sets it on every pod, the dataplanes included. `aiGateway.ledger.logLevel` sets the ledger's level (it followed `controller.logLevel`).
- portus-ledger can run as two or more replicas sharing Postgres: `aiGateway.ledger.replicas` and `aiGateway.ledger.storage.postgres` (`url` without a password, `passwordSecret`, and `tls.caSecret` or `tls.plaintext: true`). Keys, budget counters and usage are shared; a budget counter is one Postgres row every replica adds to, so ledger replicas add nothing to the overrun bound (see Fixed), and threshold events fire once per subject and window. A key change on one replica reaches data planes on the others within about two seconds. The chart refuses more than one replica without Postgres, and with two or more adds a PodDisruptionBudget and a preferred anti-affinity. One replica on SQLite stays the default.
- Usage rows older than `aiGateway.ledger.retention` (default `90d`) are deleted at start and daily.
- The ledger's `/readyz` fails while its database cannot be reached.
- `portus-ledger migrate [sqlite path]` copies a SQLite ledger (keys by hash, budget policies and counters, usage, undelivered events) into an empty Postgres in one transaction, opening the SQLite file read-only: [`docs/deployment.md`](docs/deployment.md#the-ledgers-data).
- On SIGTERM the ledger ends its key streams at once (data planes reconnect to another replica before it goes), fails `/readyz` and keeps serving syncs and usage for 5 s, then gives calls in flight up to 15 s in all and closes its store (SQLite folds its write-ahead log into the database file), inside the default 30 s grace period.
- A ledger replica that cannot read Postgres for three key refreshes (3 s) ends its key streams and refuses new ones until it can, so a revoke made through another replica reaches every data plane (within about 13 s). The ledger's readiness probe runs every 2 s and fails it after two misses, so such a replica leaves the Service within about 4 s.
- Usage batches and budget syncs carry an id (`UsageBatch.batch_id`, `SyncBatch.sync_id`); the ledger applies each once, so a batch or sync resent after a lost acknowledgement is not counted twice. A data plane resends an unacknowledged sync unchanged (leaving out subjects whose window has closed) instead of folding its spend into the next one. Ids are remembered for a day. On Postgres the ledger waits at most 1 s for a connection, under the data plane's 2 s call deadline.
- `ledger_key_version_regressions_total` counts the stored key version going backwards (a restore, or a failover to a standby that missed writes); each is also logged as an error.

### Changed
- Release builds unwind on panic instead of aborting. A panic while compiling the config is logged and counted, and the data planes keep the last config; a panic while serving a request answers 500, a panic while its response body streams ends that response with an error, a panic while its body is sent upstream answers 502, and the data plane keeps serving. Any other panic still aborts the process (controller, data plane, ledger, portus-idp), so the pod restarts rather than run on without the thread or task that panicked.
- Workflow actions are pinned by commit SHA, base images and the Dockerfile frontend by digest, and release builds use `cargo build --locked`.
- The data plane links one crypto provider, aws-lc-rs (ring is gone).
- `make build` builds all four images; `build-proxy` and `build-proxy-linux` are gone.
- Every Dockerfile in `deploy/docker` needs `--build-arg WORKTREE="$PWD"` (`make build` passes it): each checkout gets its own cargo target cache, so a build from one worktree can no longer ship another worktree's binary.
- An ExtAuthPolicy whose `extAuth.path`, or a listener `ExternalAuth` filter whose `http.path`, is not a valid URI path is refused when applied (`Accepted: False`, reason `Invalid` or `InvalidListenerFilter`) instead of failing every request.
- A Gateway's `infrastructure.annotations` under load balancer and IP prefixes (`service.beta.kubernetes.io/`, `metallb.universe.tf/`, `external-dns.alpha.kubernetes.io/` and others; see `docs/deployment.md`) no longer reach its Service unless the GatewayClass's GatewayParameters set `allowGatewayExposureAnnotations: true`; the Gateway's `Accepted` message names the keys held back. See Migration.
- A Gateway asking for a static address is now `Accepted`; whether the address can be used is reported on `Programmed` (`AddressNotUsable`, `AddressNotAssigned`), as Gateway API specifies. Before, any static value made the Gateway `Accepted: False`, reason `AddressNotUsable`. Static addresses stay unused unless the class's GatewayParameters allow them.
- A BackendTLSPolicy with `subjectAltNames` whose CA certificates cannot be used refuses every connection to the backend; before, the connection was verified against the CA and SNI only, without the subjectAltNames check.
- **Breaking: `AIProvider.spec.kind` is `spec.type`**, so it no longer shadows the resource's `kind`. The values are unchanged. See Migration.
- A Gateway or ListenerSet listener on 8081 or 9090, the ports every dataplane keeps for health and metrics, is `Accepted: False` and `Programmed: False` with reason `PortUnavailable`. Before, it was accepted and never served. Every refused Gateway listener now reports `Programmed: False` with its refusal's reason, as ListenerSet listeners already did.
- `controller.grpcPort` sets the port the controller listens on for the config stream (`PORTUS_GRPC_PORT`). Before, the controller always listened on 50051, so any other value broke the stream.
- On SIGTERM a data plane reports unready at once and keeps accepting new connections for 5 s, then closes its listening sockets and UDP ports (late clients are refused; a connection queued in the kernel but not yet accepted may be reset) and waits up to 25 s for requests and for TCPRoute and TLSRoute connections in flight. UDPRoute sessions end when the delay does: a client's next datagram goes to another pod. Before, it stopped accepting at once while the Service still sent it connections, and exited without waiting for L4 connections. Dataplane pods' `terminationGracePeriodSeconds` is 35 by default (was 30).
- With `dataplane.replicasPerGateway` of 2 or more, a Gateway's dataplane pods carry a preferred pod anti-affinity on `kubernetes.io/hostname` and a topology spread on `topology.kubernetes.io/zone` (`ScheduleAnyway`).
- **Breaking: an empty or absent tool allow-list grants no tools.** An API key's `allowed_tools` and an Agent's `spec.tools` that are empty or absent now refuse every `tools/call`; `["*"]` means any tool. Exact names and `prefix.*` are unchanged. The refusal names the fix: `tool X is refused: this key's allowed_tools is empty (set ["*"] for any tool)`, and the same for an Agent's `spec.tools`. portus-idp always issues `agent_tools` (`[]` when the Agent has no tools), and an Agent's token (with `act`, or whose `sub` is an Agent) without the claim may call no tool. `allowed_models` still treats empty as any model. See Migration.
- **An MCP tool refusal answers 403** with its JSON-RPC error (`-32002`), for API keys, OAuth tokens and Agents alike; it was 200, which status-based metrics counted as success. Budget refusals stay 200.
- Standalone mode: `PORTUS_DRAIN_DELAY_SECONDS` (default 5) sets the delay. A malformed `PORTUS_DRAIN_DELAY_SECONDS` or `PORTUS_DRAIN_SECONDS` now stops the data plane at startup (it fell back to the default), and so does a delay plus drain that is not less than `PORTUS_TERMINATION_GRACE_SECONDS` (default 35).
- AIRoute `auth.jwt` keys come from the controller, like every other JWT surface's: the controller fetches the issuer's JWKS (OpenID discovery, then `<issuer>/keys`) for the route's namespace. The ledger no longer fetches JWKS (`LEDGER_JWT_ISSUERS` is gone) and its key snapshot no longer carries issuers. A route whose keys cannot be fetched reports `ResolvedRefs: False`, reason `JWKSUnavailable`.
- portus-idp checks the tokens it issued with one `verify` (live tokens of a type, or an expired-or-not `id_token_hint`); `jsonwebtoken` is one workspace dependency.
- MCP federation calls its members at the same time (`initialize`, `tools/list`, notifications, `DELETE`), each within the route's timeout or 30 s when it sets none: one slow member delays only its own answer, and a member that does not answer in time fails `initialize` or is left out of `tools/list`. Failed notifications and session ends are logged.
- A host with 16 or more prefix and regex path rules matches through an index (prefix rules by the path's segment boundaries, regex rules starting `^` plus a literal by that literal) instead of trying each rule in turn; precedence is unchanged. Other regexes are still tried in order: anchor path regexes with `^`.
- TLSRoute Terminate builds its TLS server config once per certificate when the config is applied, not per connection.
- The AI token cache, when full, evicts expired tokens and then others, a different part of the key space each time, down to seven eighths of its capacity, instead of emptying; one caller evicts at a time, and it counts its size without locking every shard.
- Returning a connection to a full upstream pool evicts the oldest idle connection from a list the 5 s sweep keeps (rebuilt when used up), instead of sweeping every target or dropping the returned connection; expired connections are dropped by the sweep.
- portus-idp's SQLite store runs its statements on tokio's blocking pool, off the async threads; statements waiting for the database wait in async, holding no blocking thread. Both stores index `grants(family)` and every `expires` column; the indexes are created on start.
- The chart runs two controller replicas by default (`controller.replicas: 2`), spread across nodes by a preferred anti-affinity on `kubernetes.io/hostname`, with a PodDisruptionBudget (`minAvailable: 1`) when there are two or more. Losing the leader's node no longer leaves new or rescheduled dataplanes without a controller.
- The controller answers its probes from start, before leader election. `/readyz` is 503 on the leader until every watched kind has listed and the first config is compiled; a standby is Ready. The controller Service selects the `portus-gateway.dev/controller-leader` label, which the leader sets on its own pod on winning the Lease and every replica removes at start, so the data planes connect to the leader. A replica that loses the Lease (another holder, or no renewal for 10 s) exits instead of retrying for up to 60 s while still serving. `/healthz` is 503 once a compile cycle has run for 60 s. Before, `/readyz` and `/healthz` always answered 200 once bound, and a second replica, which never bound them, was restarted by its liveness probe for ever.
- The controller compiles nothing until every watched kind has listed, so a restart no longer sends the data planes a config built from half-filled caches.
- A data plane refuses a config that fails critical validation or carries another schema major: it keeps serving the last good config, counts the refusal in `proxy_watcher_errors_total{watcher="config_validation"}` and reports it to the controller, which logs it. Before, it applied the config anyway. A route with no backend (a rule whose backends are all invalid, answered with 500) is no longer counted as a validation failure.
- The config schema is 1.1.0. A data plane logs a config of another minor and applies it.
- **Breaking (config stream API):** the controller refuses a config stream whose `schema_version` is empty, as well as one of another major, and `ConfigRequest.last_applied_version` is removed (field 5 reserved; `last_applied_fingerprint` replaces it). 0.9.0 dataplanes send `1.0.0` and still connect while the upgrade rolls them.
- The ledger and portus-idp PVCs carry `helm.sh/resource-policy: keep`: `helm uninstall` no longer deletes keys, usage, sessions or refresh tokens, and a reinstall under the same release name picks them up. Delete the PVC to drop the data. Backup and restore: [`docs/deployment.md`](docs/deployment.md#the-ledgers-data).
- A data plane syncs every budget subject it holds in one call per second, not one call per subject. It drops a counter whose window has closed with nothing left to sync, or that the ledger has not answered for 10 minutes, and never one a request is using.
- Under `onLedgerUnavailable: Closed`, a data plane stops deciding a budget from its own figures once the ledger has not answered for 5 s (long enough to fail over to another ledger replica) and refuses until it answers again; before, it kept deciding locally for the whole outage. Every call from a data plane to the ledger has a 2 s deadline, and a connect makes up to 3 tries of 400 ms (a new connection through the Service may land on a frozen replica until its node is marked NotReady), with 5 s keepalive, so a frozen ledger replica holds no sync, usage report or key stream longer than that; the key watch reconnects within 5 s (was up to 30 s). A sync that fails across a window rollover drops its delta instead of adding it to the new window.
- On Postgres, a budget sync writes a policy's row only when its shape changed or once a minute, and adds all of a call's subjects in one statement: 4 data planes × 1000 subjects syncing together went from p50 418 ms to p50 43 ms.
- Usage summaries, series and exports no longer hold up budget syncs, usage writes, key reads or `/readyz`: on SQLite they read through their own read-only connection (and key reads, limits and readiness through another), on Postgres at most 4 run at once, and at most 4 usage writes hold a connection, leaving the rest of the pool to syncs, keys and readiness. SQLite writes queue up to 1024, usage reads up to 64 and short reads up to 256; past that the ledger answers 503.
- An API key issue, change, revoke or expiry moves the key version in the same transaction, and the version is never lower than the clock in microseconds: a change whose publish failed still reaches every replica's data planes, and a restored older database cannot hold data planes on old keys once a key changes. A replica publishes only a newer version than it holds.
- `/metrics` counts usage rows and pending events once a minute instead of on every scrape, and leaves out `ledger_records_stored` and `ledger_events_pending` while a count has not been taken or failed (they showed 0).
- The ledger container runs with a read-only root filesystem, no privilege escalation and no capabilities, as portus-idp does.
- The controller holds the data only of the Secrets and ConfigMaps a Gateway, ListenerSet, policy, AIProvider or the chart references. It watches every Secret's and ConfigMap's name (metadata only) and fetches the data of a referenced one; creating, changing or deleting any other Secret, ConfigMap, or a Service or EndpointSlice no compiled backend uses no longer recompiles the config. A referenced object whose fetch fails keeps its last fetched copy and is fetched again with backoff (1 s doubling to 30 s) until it succeeds; each fetch is cut at 10 s, and the controller runs at most 8 at a time. When the watch restarts, the data of every object the new list does not return is dropped, as a delete would. A BackendTLSPolicy whose CA ConfigMap's data was dropped denies its backend until the policy fetches the CA again. Every controller watch call lasts at most 60 s, so a connection cut without a reset is noticed within about a minute instead of about 5.
- Each Gateway's slice of the config is computed once per compile, and its data planes receive it only when the slice changed: a change on one Gateway no longer sends anything to the others.
- A data plane whose certificates did not change keeps its TLS resolver instead of rebuilding it on every config push.
- The config fingerprint covers every `CompiledConfig` field (the schema version too), each seeded by its field, so a TCP and a UDP route with the same content no longer cancel out.

### Fixed
- A BackendTLSPolicy rejected because its CA certificate does not resolve (missing ConfigMap, wrong kind) no longer lets requests reach its backend in plaintext; they fail with a 5xx, as the Gateway API requires.
- An ExtAuthPolicy or ExternalAuth filter whose path made an invalid URI panicked the request; it now answers 500, also when the policy fails open.
- A data plane whose clock read before 1970 panicked while applying a config; it now logs the error and keeps the last config time it recorded.
- Errors that were dropped are logged: a backend CA certificate rustls refuses, a connection that ends with an error, and metric registration failures.
- A data plane could serve past a token budget: spend settled while a budget sync was in flight was subtracted twice, so the data plane forgot it. On k3d a key with `token_limit: 300` (15 tokens a call) served 465 tokens through one data plane; it now serves 300. The bound a budget holds to: one data plane stops at the limit, plus the calls already in flight when it is reached (measured: 300 of 300 with 4 concurrent clients). Each further data plane may also spend, until the next sync tells it (at most 1 s), what it believes is left, so a budget used up within one sync interval can reach the limit times the number of data planes (measured with 2: 480 of 300, the ledger counter agreeing). Ledger replicas do not widen it.

### Removed
- Plaintext gRPC: `grpcTls.enabled` and `GRPC_TLS_INSECURE` are gone. The controller, the ledger and the dataplanes refuse to start without `GRPC_TLS_CA`, `GRPC_TLS_CERT` and `GRPC_TLS_KEY`.

### Migration
- **AIProvider:** `spec.kind` is `spec.type`. The new CRD drops `spec.kind` from every read and the 0.9.0 CRD drops `spec.type`, so neither field can be set ahead. Upgrade in this order: apply the new AIProvider CRD, re-apply every AIProvider with `spec.type`, then `helm upgrade`. Release `portus` in namespace `portus`, `<new>` the chart version:
  ```bash
  CHART=oci://ghcr.io/portus-gateway/charts/portus-gateway
  # 1. Record each AIProvider's kind (gone once the new CRD is in place), then apply the new AIProvider CRD.
  kubectl get aiproviders -A -o jsonpath='{range .items[*]}{.metadata.namespace} {.metadata.name} {.spec.kind}{"\n"}{end}' > provider-types.txt
  helm template portus $CHART --version <new> --show-only templates/crds/aiprovider.yaml | kubectl apply --server-side --force-conflicts -f -
  # 2. Re-apply every AIProvider with spec.type.
  while read -r ns name type; do
    kubectl patch aiprovider -n "$ns" "$name" --type merge -p "{\"spec\":{\"type\":\"$type\"}}"
  done < provider-types.txt
  # 3. Upgrade.
  helm upgrade portus $CHART --version <new> -n portus -f my-values.yaml
  ```
  Between steps 1 and 3 the provider's AIRoutes may have no backend. An AIProvider without `spec.type` is `Accepted: False` (`spec.type is not set: set it to one of …`). On a cluster whose `aiproviders` CRD still lists `v1alpha1` in `status.storedVersions`, the post-upgrade `migrate-storage` Job fails on every such AIProvider and names it: re-apply each with `spec.type`, then run `helm upgrade` again. Update the source manifests too (Git, Helm values, anything that re-applies AIProviders).
- Before upgrading, list auth policies that are not in effect: `kubectl get basicauthpolicies,apikeyauthpolicies,jwtauthpolicies,extauthpolicies -A -o json | jq -r '.items[] | select(any(.status.ancestors[]?.conditions[]?; .type=="Accepted" and .status=="False" and .reason!="Conflicted")) | "\(.kind) \(.metadata.namespace)/\(.metadata.name)"'`. After the upgrade each one closes its route (401, or 500 for ExtAuthPolicy, for every request). Create the missing Secret or ReferenceGrant, fix the spec, or delete the policy if the route is meant to be open.
- **A data plane no longer goes unready when its controller stream is down.** It is unready only before its first config and while draining. In 0.9.0 it went unready once the stream was down and its last config change was over 120 s old, so stopping the controller on a quiet cluster took every Gateway out of its Service within seconds. Alerts or runbooks that read dataplane readiness as controller health must alert on `grpc_stream_connected == 0` instead (for more than 5 minutes).
- **Tool allow-lists:** on its first 0.10.0 start the ledger rewrites every stored key whose `allowed_tools` is empty to `["*"]` and logs how many, so existing keys keep calling every tool; it runs once, and a key created empty afterwards stays empty. Create keys meant for MCP with `"allowed_tools":["*"]` or a list from now on. Upgrade the ledger before or with the data planes: until it has run the rewrite, a 0.10.0 data plane refuses tool calls by every key stored with no list. Give every Agent that should call tools a `spec.tools` (`["*"]` for any) before upgrading: from 0.10.0 an Agent without one gets tokens that may call no tool, and the data plane refuses an Agent's token without `agent_tools`. Rolling back to 0.9.0 reads every empty list as any tool again, so keys created empty on 0.10.0 can then call every tool: give them a list before rolling back.
- **MCP clients that send JSON-RPC batches** (a JSON array body) to an MCP route, federated or not, now get 400 with `-32600`; send one request per POST.
- **MCP tool refusals are 403, not 200.** Alerts or clients that read a 200 with `-32002` as a refusal see the same body on 403. MCP requests with a `Content-Encoding` now get 400; send them uncompressed.
- Standalone mode: if you set `PORTUS_DRAIN_SECONDS` above 29, also set `PORTUS_TERMINATION_GRACE_SECONDS` to your pod's `terminationGracePeriodSeconds`, which must exceed the delay plus the drain, or the data plane refuses to start.
- Remove `aiGateway.jwt.issuers` from your values; AIRoute issuers need no listing. The controller must reach each AIRoute issuer over https (or http to an in-cluster Service).
- A JWTAuthPolicy, RequestFilter or AIRoute `auth.jwt.issuer` outside the IdentityProvider's namespace that names a Portus IdentityProvider's issuer now has its keys fetched from that issuer: the controller must reach the issuer's URL, or set `jwksUri`. AIRoutes can name the IdentityProvider with `identityProviderRef` instead.
- Two IdentityProviders naming one issuer: the younger is now refused (`Conflicted`); give it its own issuer.
- The controller's ClusterRole drops the verbs it never called: `get` on watched kinds, `update` on `/status` and on several kinds, `delete` on Services, Deployments, PodDisruptionBudgets and Secrets, `get`/`list`/`watch` on PodDisruptionBudgets, `update` on Leases, and all access to Events. It gains `update` on `gateways/finalizers`, `identityproviders/finalizers` and `oidcclients/finalizers`, which setting a `blockOwnerDeletion` owner reference needs where OwnerReferencesPermissionEnforcement is on (OpenShift). A role managed outside the chart can make the same changes; one cut further breaks the controller.
- `portus-types`: the bundled-roots client moved from `jwks::client_builder`/`jwks::client` to `https::client_builder`/`https::client` (feature `https-client`); `https::client` returns a `Result`.
- Add `audiences` to every JWTAuthPolicy and RequestFilter `jwt` provider, and `audience` to every AIRoute `auth.jwt`. Existing objects without one stay stored but are not accepted (JWTAuthPolicy, RequestFilter: `Accepted: False`, reason `Invalid`; AIRoute: every token refused, `ResolvedRefs: False`, reason `InvalidAuthJwt`) until it is added.
- Add `auth` to every AIRoute; a route meant to be open says `auth: {none: {}}`.
- A JWKS URI or issuer on plain http outside the cluster, behind a redirect to http, or larger than 1 MiB is no longer fetched; serve it over https.
- Gateways that set load balancer or IP annotations through `spec.infrastructure.annotations` lose them from their Service on upgrade (the cloud controller may then reconfigure or replace the load balancer). Before upgrading, move them to the GatewayClass's GatewayParameters `service.annotations`, or set `allowGatewayExposureAnnotations: true` there. Find them with `kubectl get gateway -A -o json | jq -r '.items[] | select(.spec.infrastructure.annotations // {} | keys | any(test("^(service\\.beta\\.kubernetes\\.io|service\\.kubernetes\\.io|metallb\\.universe\\.tf|external-dns\\.alpha\\.kubernetes\\.io|cloud\\.google\\.com|networking\\.gke\\.io|kube-vip\\.io|lbipam\\.cilium\\.io|io\\.cilium)/"))) | .metadata.namespace + "/" + .metadata.name'`.
- A GatewayClass `parametersRef` is now read. One that names anything other than a `portus-gateway.dev` GatewayParameters (with `namespace` set) that exists and is valid leaves the GatewayClass and every Gateway of the class `Accepted: False`, reason `InvalidParameters`, and stops their dataplane objects from being updated. Before upgrading, remove such a `parametersRef` or point it at a GatewayParameters: `kubectl get gatewayclass -o custom-columns=NAME:.metadata.name,REF:.spec.parametersRef`.
- Remove `grpcTls.enabled` from your values; with `false` you ran without mTLS, and the upgrade turns it on (the chart generates the Secret unless `grpcTls.secretName` is set).
- `grpcTls.dataplaneCertValiditySeconds` (and `PORTUS_DATAPLANE_CERT_VALIDITY_SECONDS`) must be a whole number of at least 600; anything else stops the controller at start with a message naming the value.
- An AIRoute's budget is enforced on a Gateway in another namespace only through the grant, so 0.9.0 dataplanes (no grant) are limited to their own namespace until they roll to 0.10.0. Their usage rows carry no grant either, so the ledger drops them (counted in `ledger_records_out_of_scope_total`): roll the dataplanes promptly. Grants last 24 hours: a controller outage longer than that limits each dataplane to its own namespace's budgets and drops its usage rows.
- The ledger needs `PORTUS_GRANT_SIGNER`, the DNS name on the controller's gRPC certificate; the chart sets it. With your own `grpcTls.secretName`, `tls.crt` must name the controller as the dataplanes dial it (it already had to).
- Imported API keys shorter than 32 characters keep working; new imports must meet the minimum. Replace short ones.
- The generated gRPC TLS Secret gains `ca.key`. On upgrade from 0.9.0 the chart sees it missing and generates a new CA and server certificate; the new controller then issues every Gateway's dataplane certificate from it. Nothing to do; a 0.9.0 dataplane cannot reconnect to the new controller until its Deployment rolls to 0.10.0, which the upgrade does, and keeps serving its last config meanwhile.
- With `grpcTls.secretName` (your own Secret): add `ca.key`, the private key of the CA in `ca.crt` that signs dataplane certificates. Until you do, no Gateway is provisioned, every dataplane's config stream stays down (the old shared certificate is refused: it names no Gateway) and the Gateway reconcile logs `has no \`ca.key\` key`; dataplanes keep serving their last config. Then rotate `tls.crt`/`tls.key`: 0.9.0 copied that server key into every Gateway's namespace, so anyone who could read Secrets there holds it. `tls.crt` no longer needs `clientAuth`, but it must carry `serverAuth`: it is a server certificate and signs the ledger grants.
- A dataplane needs all of `GRPC_TLS_CA`, `GRPC_TLS_CERT` and `GRPC_TLS_KEY` (the provisioner sets them); `GRPC_TLS_CA` alone is refused at start.
- **`AIUsagePolicy.onLedgerUnavailable` defaults to `Closed`** (was `Open`): a policy that does not set it now refuses requests while the data plane holds no figure for the subject and cannot reach the ledger. Set `onLedgerUnavailable: Open` on policies that should keep serving through a ledger outage.
- Budget sync is a new RPC: 0.9 data planes get `UNIMPLEMENTED` from the new ledger and treat it as the ledger being unreachable (`onLedgerUnavailable`) until they are upgraded too. `helm upgrade` replaces both; the gap is the data plane rollout.
- Two or more ledger replicas need Postgres with synchronous replication if it fails over (or accept what an asynchronous failover loses: revokes, spend and usage), and NTP on every node: [`docs/deployment.md`](docs/deployment.md#the-ledgers-data).
- Moving from SQLite to Postgres: stop the ledger, run `portus-ledger migrate`, then upgrade to Postgres storage ([`docs/deployment.md`](docs/deployment.md#the-ledgers-data)). Restore a Postgres backup with the ledger scaled to 0.


## [0.9.0] - 2026-12-19

### Security
- A data plane cached a verified AIRoute bearer token by the token alone, so a token verified on one AIRoute was accepted on any other, whatever its issuer, audience or tools policy, with the first route's tool grants; and it kept being accepted after the route's `auth.jwt` changed or its issuer's keys were removed, until the token expired. The cache is now keyed by the token, the route's issuer, audience, claim names and tools policy, and the issuer's keys. Present in 0.8.3 and earlier.
- A token with no `aud` claim passed an audience requirement: AIRoute `auth.jwt.audience`, JWTAuthPolicy `audiences` and listener JWT filters checked `aud` only when the token carried one. Where an audience is configured, a token must now carry a matching `aud`; where none is, nothing changes. Present in 0.8.3 and earlier.

### Added
- `docs/idp-quickstart.md`: put Grafana and whoami (behind oauth2-proxy) behind one login on k3d, with the bundled mock upstream or your own. The manifests are in `deploy/examples/idp-sso/`, and `deploy/examples/idp-sso/check.sh` runs the page on a new cluster and logs in to both apps with one upstream login.
- portus-idp can run as two or more replicas sharing Postgres: `idp.replicas` and `idp.storage.postgres` (`url` without a password, `passwordSecret`). Any replica finishes a login, consent or refresh another started; codes, refresh tokens and pending logins stay single-use across replicas, and refreshes of one family take turns through a Postgres advisory lock, so the upstream sees each refresh token once. The connection to Postgres uses TLS, verified against `idp.storage.postgres.tls.caSecret` (plain text only with `tls.plaintext: true`). The chart refuses `idp.replicas` above 1 without Postgres, and with two or more adds a PodDisruptionBudget and a preferred anti-affinity that spreads the replicas across nodes. One replica on SQLite stays the default and behaves as before. Moving from SQLite to Postgres copies nothing: users log in again and refresh tokens issued before stop working.
- Back-channel logout (OpenID Connect Back-Channel Logout 1.0): `OIDCClient.spec.backchannelLogoutURI`. A logout at portus-idp's `/logout` POSTs a signed `logout_token` (`typ: logout+jwt`, with `sub` and `sid`) to each application that got tokens in that browser session and set the URI, whichever replica the logins went through; session expiry, `/revoke` and an upstream logout send nothing. It reaches applications that implement Back-Channel Logout 1.0. Delivery runs in the background and never delays the logout: a queue of 1024 with at most 64 for one receiver, 16 at a time and 2 per receiver, 5 s per POST, up to 3 retries on no answer or a 5xx, no redirects followed; `portus_idp_backchannel_logout_total{result}` counts `ok`, `failed` and `dropped`. The URI must be `https` with a host name (not an IP address), or `http` to an in-cluster Service (`*.svc`, `*.svc.cluster.local`); anything else makes the OIDCClient `Accepted: False`, reason `Invalid`. An `https` host is not checked by the address it resolves to, so grant `create` on OIDCClient only to people trusted to choose where portus-idp sends a POST. An `https` receiver needs a publicly trusted certificate, or one from the CA in the new chart setting `idp.backchannelLogout.caSecret`. ID tokens now carry `sid`, and discovery advertises `backchannel_logout_supported` and `backchannel_logout_session_supported`. Sessions from before this release keep working; an application that got its tokens before the upgrade is not told of a logout, one that signs in after it is.

### Changed
- **IdentityProvider, OIDCClient and Agent are `portus-gateway.dev/v1beta1`.** The API is settled: later changes to these kinds keep existing objects working. `v1alpha1` is still served for this release, with the same schema and a deprecation warning, and objects are stored as `v1beta1`. See Migration.
- **Breaking: an AIRoute names the credentials it accepts under `auth`.** `requireApiKey` is removed; `auth.apiKeys: {}` accepts Portus API keys, `auth.jwt` accepts OAuth tokens, and with both either is accepted. A route whose `auth` names neither is open.
- **Breaking: an MCP AIRoute with `auth.jwt` names where tool grants come from.** `toolsClaim` no longer defaults to `scope`; set `toolsByGroup` (tools per group), `toolsClaim` (a token claim listing tools; `scope` for MCP clients that step up) or `tools: Any` (every authenticated caller may call every tool). With none, every `tools/call` is refused and the route's `ToolGrants` condition is `False` and lists the three; an empty `toolsByGroup` grants nothing and reports `EmptyToolsByGroup`. A token without the named claim, or whose groups map to nothing, may call no tool (before, a token without the claim could call any). A delegated token's `agent_tools` still only narrows its user's grant.
- Refusals name what was expected, what was found and the setting to change: a refused tool names the tools claim, the values it held and `auth.jwt.toolsClaim` (or the groups and `auth.jwt.toolsByGroup`); a refused token exchange names the token's `aud` and the `resource` to request; audience, scope, delegation and client-type refusals in portus-idp name the Agent or OIDCClient field.
- A ref to an IdentityProvider that does not exist sets `ResolvedRefs=False` (reason `IdentityProviderNotFound`) on the AIRoute, OIDCClient or Agent, and the message lists the IdentityProviders that do exist. AIRoutes are re-checked when their IdentityProvider is created, changed or deleted.
- A 401 on an AIRoute names the credentials it accepts: a bearer token on a route with only `auth.jwt`, a Portus API key or a bearer token on a route with both.
- An Agent with `certificateBound: true` reports a `ClientCertificates` condition: `False` when a Gateway listener serving its issuer has no `spec.tls.frontend` client-certificate validation.
- portus-idp refuses (`invalid_grant`) an authorization code whose browser session has ended, for example by a logout between `/authorize` and `/token`.
- portus-idp's `/readyz` also fails while its store cannot be reached, and on SIGTERM it keeps serving for 5 s, then finishes the requests in flight.
- portus-idp's `/token` answers `503 temporarily_unavailable` with `Retry-After: 1`, not `500 server_error`, when its store is busy or unreachable (no connection or lock in time, Postgres down). A refresh that could not get its connection or lock has used nothing up and can be retried.

### Fixed
- An AIRoute with `auth.jwt` but without `requireApiKey: true` checked no credentials at all, and passed the client's `Authorization` header to the backend. Such a route now refuses a request without a valid token with 401 and the `WWW-Authenticate` challenge.
- An AIRoute whose `auth.jwt` fails validation (for example `tools: Any` with `toolsClaim`) was served as if it named no credential. It now refuses every request with 401 until `auth.jwt` is fixed; its `ResolvedRefs` condition is `False` with reason `InvalidAuthJwt` and says what is wrong. A route with `auth.apiKeys` and an invalid `auth.jwt` now refuses Portus API keys too, and so does a route whose `auth.jwt.identityProviderRef` names a missing IdentityProvider.

### Migration
The new AIRoute CRD drops `requireApiKey`, and the 0.8.3 CRD drops `auth.apiKeys`, so an AIRoute can't carry the new field before the upgrade and loses the old one as soon as the new CRD is in place. A plain `helm upgrade` therefore opens every route that had `requireApiKey: true`. Upgrade in these five steps, with the controller stopped while the AIRoutes change (data planes keep serving their last config); the commands are in [`docs/deployment.md`](docs/deployment.md#from-083-airoute-auth-and-the-idp-kinds-at-v1beta1):
1. Scale the controller to 0.
2. List the AIRoutes with `requireApiKey: true`, then apply the new AIRoute CRD from the chart (after it, the field is gone from every read).
3. Patch each listed AIRoute to `auth: {apiKeys: {}}`.
4. On an MCP route with `auth.jwt`, add one tools source: `toolsByGroup` (tools per group), `toolsClaim` (`scope` reads tools from `scope` as 0.8.3 did; a token without that claim then gets no tools, where 0.8.3 let it call any), or `tools: Any` (authentication alone is the gate).
5. `helm upgrade`, which brings the controller back.

Update the source manifests too (Git, Helm values, anything that re-applies AIRoutes): an AIRoute applied later with `requireApiKey` and no `auth.apiKeys` is open.

IdentityProvider, OIDCClient and Agent need nothing before upgrading. `helm upgrade` keeps every OIDCClient Secret, browser session and refresh token, and portus-idp opens a 0.8.3 SQLite database as it is (it adds its new table and column on start). Objects written as `v1alpha1` are served as `v1beta1`, and `kubectl` shows them as `v1beta1` once its discovery cache refreshes (`kubectl api-resources` refreshes it now). Change `apiVersion: portus-gateway.dev/v1alpha1` to `v1beta1` in your manifests for these three kinds: the next release stops serving `v1alpha1`, and its notes say what to run before upgrading to it.

Don't `helm rollback` to 0.8.3: it fails on the IdP CRDs, after it has put back the 0.8.3 workloads and AIRoute CRD, so every migrated AIRoute is open. See [`docs/deployment.md`](docs/deployment.md#from-083-airoute-auth-and-the-idp-kinds-at-v1beta1) for going back.

## [0.8.3] - 2026-12-18

### Fixed
- A Service whose pods span several EndpointSlices that carry the same port (over 100 pods, dual-stack, or a rollout that changes the pods' container ports) routed only to the last slice seen, and returned an empty 500 for every request once that slice's pods went not-ready. The trigger was adding a Service port that only the new pods expose. Ready endpoints are now kept per slice and merged per Service port, and a deleted slice's pods are dropped as soon as the delete is seen.

## [0.8.2] - 2026-12-14

### Added
- `IdentityProvider.spec.workloadCertificates.spiffeIDPrefixes`: lets Agents in a named namespace list SPIFFE ids outside `/ns/`, such as `spiffe://example.org/site/<name>` certificates for remote sites. Each entry is a `namespace` and a `prefix` that ends in `/` and is not under `/ns/`. None by default, and an Agent's own namespace cannot grant it. An Agent that lists an id outside `/ns/<its namespace>/` without a matching grant is `Accepted: False`, reason `NotAllowed`, and its live tokens are refused. Certificate login, the chain check against `caCertificateRefs`, `revokedBefore` and certificate-bound tokens work as for namespaced ids.

## [0.8.1] - 2026-12-14

### Added
- Proxied requests carry `X-Forwarded-Proto` (`https` on a TLS-terminating listener, else `http`) and `X-Forwarded-Host` (the Host the client asked for), next to the existing `X-Forwarded-For` and `X-Real-IP`. Both come from the connection and replace a client's own values; a route's RequestHeaderModifier can still override them. Apps that build absolute URLs from the request now produce `https://` links for HTTPS clients (#7).

### Fixed
- A Service whose `targetPort` is a name (`port: 80, targetPort: http`) got an empty 500 for every request: the named port fell back to the Service port, which matched no endpoints. It is now resolved from the EndpointSlice port of the same name, for routes and for AIProviders backed by a cluster Service (#6).

## [0.8.0] - 2026-12-12

### Added
- `TrafficPolicy` (`portus-gateway.dev/v1alpha1`): timeouts, retries, CORS and a rate limit in one policy, using the Gateway API shapes (`timeouts` as Durations: `request`, `backendRequest`, plus `connect`; `retry` as HTTPRouteRetry: `attempts`, `codes`; `cors` as HTTPCORSFilter; `rateLimit` as before). It names its targets in `targetRefs` (Gateway, HTTPRoute, GRPCRoute, AIRoute; up to 16). A route takes each member from its own TrafficPolicy and, where that leaves one out, from its Gateway's. Status-code retries (`retry.codes`) are new for GRPCRoutes, AIRoutes and whole Gateways. CEL rules in the CRD refuse an empty policy, a group that does not match the target kind, and a `backendRequest` longer than `request`.
- Every policy kind reports GEP-713 `status.ancestors`: one entry per Gateway the policy takes effect on (a route's accepted parents; for a Service, the Gateways of the routes sending to it), with `Accepted` and a `Programmed` that follows that Gateway's own data planes. A target that does not exist is reported with `Accepted: False`, reason `TargetNotFound`. Policies re-evaluate when their target appears, changes or goes away. Other controllers' ancestor entries are kept.

### Changed
- **Breaking:** TimeoutPolicy, RetryPolicy, CORSPolicy and RateLimitPolicy are removed; their settings move to TrafficPolicy. Convert them before upgrading: see the upgrade notes in docs/deployment.md. The upgrade leaves the old CRDs installed; delete them afterwards.
- **Breaking:** policy status moved from `status.conditions` to `status.ancestors[*].conditions` on CircuitBreakerPolicy, ConnectionPolicy, BasicAuthPolicy, APIKeyAuthPolicy, JWTAuthPolicy, ExtAuthPolicy, IPAllowlistPolicy, RequestBodySizeLimitPolicy, HealthCheckPolicy and AIUsagePolicy. Printer columns follow.
- An HTTPRoute rule's own `timeouts` take precedence over a policy's, field by field, as the policy docs said. A TimeoutPolicy used to override them.
- A policy on a Gateway listener (`sectionName`) now always beats one on the whole Gateway; which applied used to depend on map order. Conflicts between TrafficPolicies are resolved oldest-first on every compile, so the winner no longer depends on map order either.
- The policy CRDs' `gateway.networking.k8s.io/policy` label is `Inherited` for kinds that can target a Gateway and `Direct` for the rest (was `direct` for all).
- Backends are named `namespace/name` in the compiled config, so the `service` label on data plane metrics and the access log read `apps/web` where they read `web`.

### Fixed
- Two Services with the same name and port in different namespaces shared one endpoint pool: a Gateway could send a route's traffic to the other namespace's pods. Backends are now keyed by namespace as well.
- A refused OIDCClient or Agent never showed why: its status write sent `clientID: null` (or `agentID: null`), which the API server refused. The field is now left out until the object is registered.

## [0.7.6] - 2026-12-12

### Added
- `Agent.spec.workloads[].revokedBefore` (with `spiffeID`): revokes a workload certificate by cut-off, for certificates without a revocation list. A certificate issued before it no longer logs in at portus-idp. The Agent's tokens issued before it are refused at once: by data planes (as `sub` or anywhere in the `act` chain, cached tokens included) and by portus-idp when presented for exchange.

## [0.7.5] - 2026-12-12

### Added
- `/revoke` of a refresh token also revokes the upstream refresh token its family held, at the upstream's `revocation_endpoint` (RFC 7009), so the upstream's grant ends too. Best effort: the family is revoked at the issuer whatever the upstream answers.

### Fixed
- AIProvider and AIRoute `Programmed` stayed `False` ("Waiting for data plane to apply configuration") while serving: they were evaluated before the data plane acknowledged and never again. Providers now follow data plane acknowledgements; routes are checked again until programmed.

### Removed
- `upstream.oidc.logout.type: Redirect` (0.7.4). For WorkOS Connect sign-ins the `sid` claim names a consent, not an AuthKit session, so the logout URL never returned to the issuer. `EndSession` remains. For providers without upstream logout, have the application send `prompt=login` on the next sign-in.

## [0.7.4] - 2026-12-11

### Added
- `IdentityProvider.spec.upstream.oidc.logout`: logging out at the issuer also ends the user's session at the upstream, so the next login asks for credentials again. `EndSession` uses OpenID RP-Initiated Logout at the upstream's `end_session_endpoint` with its ID token as `id_token_hint`; `Redirect` sends the session id (claim `sid` of the upstream's access token, else its ID token) to the provider's own logout URL (WorkOS). The browser comes back to the new `<issuer>/logout/callback`, which goes on to the application's `post_logout_redirect_uri` with `state`. Register that address with the upstream. Sessions without what the upstream needs end only at the issuer, as before.

## [0.7.3] - 2026-12-11

### Added
- `AIProvider.spec.credential.oauth2`: the controller mints the provider's credential with the OAuth 2.0 client credentials grant, from a client id and secret in a Secret (`tokenURL` or `issuer` discovery; `ClientSecretBasic` or `ClientSecretPost`; optional `scopes`, `audience` and `resource`). The token is replaced at 80 % of its lifetime: with the refresh_token when one was issued, otherwise by client credentials. One fetch serves every data plane replica. The client secret stays in the controller. Failures back off from 5 s to 5 min, and a token that is still valid stays in use meanwhile. Once it has expired, the provider's routes answer 503 (MCP: JSON-RPC `-32005`) and never forward without the credential. A changed client Secret mints a new token within 5 s. AIProvider status gains `CredentialReady` and `status.credential` (client id, last fetch, expiry, last error code, failures), the controller's `/metrics` count fetches and failures per provider, and ledger rows carry `upstream_client`. A request refused for want of a token is recorded as `upstream_credential_unavailable`.

## [0.7.2] - 2026-12-11

### Added
- Tokens from an OIDCClient's hand-off to an Agent, and every token exchanged from them down the chain, carry `handoff_by: <client id>`: the client is named without becoming an actor in `act`.
- `IdentityProvider.spec.claims.sources.<claim>` names where each standard user claim comes from (`IDToken`, `AccessToken` or `UserInfo`); `claims.groups.source` takes `UserInfo` too. A claim with a source comes only from there. `upstream.oidc.accessTokenAudience` optionally checks the upstream access token's `aud`.

### Changed
- A token an OIDCClient hands to an Agent (`tokenExchange`) lives no longer than the Agent's `tokenTTL` (default 5m), not the user token's full life.

## [0.7.1] - 2026-12-11

### Added
- `IdentityProvider.spec.claims.groups.source: AccessToken` reads the groups claim from the upstream's access token (a JWT it signed for the same subject) at login and every refresh, for providers such as WorkOS that add custom claims only there.
- Access tokens portus-idp issues carry `groups` when their scope includes `groups`, so resource servers can authorize on groups without calling userinfo.

## [0.7.0] - 2026-12-11

### Added
- OpenID Connect provider. `IdentityProvider` (`portus-gateway.dev/v1alpha1`, in the release namespace) serves an issuer through a Gateway and hands each login to one upstream OpenID provider; `OIDCClient` registers an application, with its credentials written to a Secret in its namespace. The controller creates and rotates the RS256 signing keys and hands them to the data planes, so a JWTAuthPolicy naming the issuer needs no fetch. The new `portus-idp` component (chart value `idp.enabled`, image `ghcr.io/portus-gateway/idp`) serves discovery, keys, authorize, token, userinfo, revocation (RFC 7009) and RP-initiated logout: authorization code with PKCE, `client_secret_basic`/`client_secret_post`/public clients, sessions with `prompt` and `max_age`, and refresh tokens with `offline_access` that rotate on every use (reuse revokes the family) and, with `revalidateOnRefresh` (default on), refresh the upstream login each time and fail closed. MCP clients: Client ID Metadata Documents (`clientIDMetadataDocuments.allowedHosts`, a fenced fetch), a consent page remembered per user, client and scope, resource indicators bound to the access token's audience, and a 403 `insufficient_scope` step-up on AIRoutes whose tools come from `scope`; `AIRoute.auth.jwt.identityProviderRef` trusts an IdentityProvider with the controller's keys. Agents and services: `client_credentials` for Confidential clients; the new `Agent` kind (`portus-gateway.dev/v1alpha1`) names the service accounts that are an agent, the audiences and MCP tools its tokens may reach, and whether it may act for users. An Agent logs in with its pod's projected service-account token (a JWT client assertion checked by TokenReview), exchanges a user's token meant for it for one that acts for the user (RFC 8693, nested `act`, scopes, tools and lifetime only narrow, `maxDepth`), or presents an ID-JAG from the upstream; a Confidential OIDCClient with `tokenExchange.agents` hands a logged-in user (or one whose refresh token it holds) to an Agent of its namespace without appearing in the `act` chain, and delegated tokens carry the user's `email` so the ledger's `on_behalf_of` is the address; an Agent reports `WorkloadShared` when another Agent names one of its service accounts; IdentityProviders opt namespaces in with `allowedAgents` and `allowedDelegation`. A disabled Agent's live tokens are refused by the data planes at once, cached or not. An Agent that connects with a TLS client certificate gets tokens bound to it (RFC 8705 `cnf.x5t#S256`), and `certificateBound: true` requires one; the data planes accept any certificate-bound token only over a connection presenting that certificate, and report the client certificate chain to backends in `x-portus-client-cert`, replacing any value the client sent. Agents can also name `spiffeID` workloads and log in with a pod (workload) certificate alone (RFC 8705 `tls_client_auth`), checked against the IdentityProvider's `workloadCertificates` CAs (ConfigMaps or ClusterTrustBundles). The OpenID Foundation conformance suite's Basic OP, Config OP and RP-Initiated Logout OP plans pass. See `docs/identity-provider.md`.

### Fixed
- A JWTAuthPolicy trusting a Portus IdentityProvider's issuer could lose the issuer's keys after a controller restart: a key fetch that started before the IdentityProvider registered, and failed, replaced its keys with none, and the route refused every token until the IdentityProvider next changed.

## [0.6.1] - 2026-12-10

### Fixed
- Endpoints with an IPv6 address were skipped (`not an IP address and port`), so an upstream that resolves only to IPv6 had no endpoints. Bare and bracketed IPv6 addresses are now accepted.
- Rules on one path that differ only by their header, query or gRPC matches (two MCP rules on `/mcp` told apart by a header, for example) were reported as a `duplicate route key -- possible compiler bug`, and each report incremented `proxy_watcher_errors_total{watcher="config_validation"}`. Both rules always routed; the false warning and count are gone.
- An unreachable ledger was visible only as a log warning, while usage was buffered and then dropped. The data plane now exports `proxy_ledger_connected{stream}`, `proxy_ledger_pending_records`, `proxy_ledger_records_sent_total`, `proxy_ledger_send_failures_total` and `proxy_ledger_records_discarded_total` (see `docs/deployment.md`).

## [0.6.0] - 2026-12-10

### Added
- Gateway listener filters (Gateway API v1.7 experimental, GEP-5224) on HTTP and HTTPS listeners, run in order before route matching: `ExternalAuth` over HTTP, and `ExtensionRef` to the new `RequestFilter` kind (`portus-gateway.dev/v1alpha1`), which sets a request header or verifies a JWT as JWTAuthPolicy does. gRPC authorization, `forwardBody` and filters on ListenerSet listeners are rejected with `UnsupportedValue`. See `docs/listener-filters.md`.

### Fixed
- A request whose `Host` had capital letters (`Host: API.Example.com`) got `404` on a route for `api.example.com`. Hostnames are now matched case-insensitively.

## [0.5.0] - 2026-12-09

### Changed
- Gateway API v1.7.0 (experimental channel): 141 of 141 conformance tests pass across the HTTP, GRPC, TLS, TCP and UDP profiles, with 0 failures and 0 skips. Install the v1.7.0 CRD bundle before upgrading. Kubernetes 1.32+ is still required. The chart's ListenerSet CRD is the v1.7.0 copy.
- Retry claims follow the v1.7 feature split: `HTTPRouteRetryCodes`, plus `HTTPRouteRetryConnectionError`, which a rule `retry` without codes already did. `attempts: 0` disables retries.
- Dependencies: kube 5 / k8s-openapi 0.29, reqwest 0.13 (with the bundled Mozilla roots pinned, so the host trust store is ignored), jsonwebtoken 12, notify 9, rusqlite 0.43, criterion 0.8, and serde-saphyr in place of serde_yaml_ng. rustls-pemfile is dropped. OSV scan of the lockfile is clean.

### Added
- A TLSRoute in Terminate mode re-encrypts to its backend when a BackendTLSPolicy targets the backend Service. The policy CA is the only trust anchor, its hostname is the SNI and is verified, its subjectAltNames are required, and the Gateway's backend client certificate is presented (BackendTLSPolicyTLSRouteTerminate).

### Fixed
- `timeouts.request` restarted on every retry attempt, so a sequence of retries could run far past it. With both timeouts set, `backendRequest` was not applied per attempt. The request deadline now starts when the request arrives and every attempt shares it; each attempt is also bounded by `backendRequest`.
- A Gateway with a name longer than 63 characters was never provisioned: the full name went into label values, which are limited to 63. Such names are now shortened to 54 characters plus an 8-character hash. Shorter names are unchanged, so existing Deployments keep their selectors.
- BackendTLSPolicy status writes removed other controllers' `ancestors` entries and wrote an outdated controller name. Foreign entries are now kept, our entry is written under the GatewayClass controller name, and entries under the old name are replaced.
- ACME-issued certificates stay on P-256 (rcgen 0.14.12 changed its default key to P-384).

## [0.4.0] - 2026-10-07

### Removed

- **The Pingora network stack.** Rama, the default since 0.2.4, is the only stack: it measured 3–31 % more throughput on every payload rung with 2–2.6× less memory. `dataplane.networkStack` and `PORTUS_NETWORK_STACK` are gone (a leftover value is ignored), as are the `pingora` cargo feature and the vendored `pingora-core` patch. The full test suite runs in about 30 s instead of 2.5 min.

## [0.3.0] - 2026-10-07

New auth policies, request tracing, and CRDs at `v1beta1` that the chart now upgrades. Installs from 0.2.12 or earlier hand the CRDs to Helm once before upgrading: [`docs/deployment.md`](docs/deployment.md#upgrading).

### Added

- **JWTAuthPolicy.** Bearer JWTs on HTTPRoutes, GRPCRoutes and Gateways, verified against one or more issuers (`jwt.providers[]`: `issuer`, `audiences`, optional `jwksUri`, `claimToHeaders`). The controller fetches each issuer's JWKS (OpenID discovery, refreshed every 5 minutes) and ships it in the config; data planes never call the issuer. Unfetchable keys refuse every token and report `ResolvedRefs: False` (`JWKSUnavailable`). Claim headers replace any client-sent copies. See [`docs/policies.md`](docs/policies.md#jwtauthpolicy).
- **ExtAuthPolicy.** Forward-auth on HTTPRoutes, GRPCRoutes and Gateways: a `GET` to an authorization Service with the client's headers and `X-Forwarded-*`; a 2xx forwards (copying `responseHeaders` into the backend request), anything else is returned to the client as it is. Works with oauth2-proxy, Authelia and Authentik. `timeoutMs`, `failOpen`, `requestHeaders`. See [`docs/policies.md`](docs/policies.md#extauthpolicy).

- **OpenTelemetry tracing.** One `SERVER` span per forwarded request, exported over OTLP/gRPC, continuing the client's W3C `traceparent` and passing the backend a `traceparent` with the gateway's span as parent. Standard `OTEL_*` configuration (samplers, service name, resource attributes, headers, timeout); in the chart, `dataplane.tracing.endpoint`, `.sampler` and `.samplerArg`. Off by default. See [`docs/deployment.md`](docs/deployment.md#tracing).

### Changed

- **CRDs promoted to `portus-gateway.dev/v1beta1`.** `v1alpha1` is still served with the same schema and a deprecation warning; update manifests before a later release drops it.
- **The chart upgrades Portus's CRDs.** They moved from `crds/` into the templates with `helm.sh/resource-policy: keep` (`crds.install`, default true). Installs from 0.2.12 or earlier run `deploy/helm/adopt-crds.sh <release> <namespace>` once before upgrading. See [`docs/deployment.md`](docs/deployment.md#upgrading).
- Data plane: request metrics are resolved once per endpoint pool, request headers use typed names, and the HTTP/2 upstream connection set is lock-free (about 3 % less CPU per request at a fixed rate).

### Fixed

- BasicAuthPolicy and APIKeyAuthPolicy accepted a cross-namespace Secret only through a ReferenceGrant whose `from.group` was `gateway.networking.k8s.io`, a group those kinds are not in. They now require `portus-gateway.dev`, like ExtAuthPolicy; a grant written for the old group must change its `from.group`.

## [0.2.12] - 2026-10-01

Standalone mode (`PORTUS_CONFIG_FILE`) as a plain reverse proxy: [`docs/standalone.md`](docs/standalone.md).

### Added

- **ACME certificates in standalone mode.** `tls: { acme: { domains } }` on an HTTPS listener plus a top-level `acme: { email, directory, cache_dir, challenge, ca_file }` (Let's Encrypt by default). One certificate per domain, selected by SNI, proven over `http-01` (answered on every plain HTTP listener before routing) or `tls-alpn-01` (answered in the HTTPS handshake). A self-signed placeholder serves until the first issuance; renewal at two thirds of the lifetime; failed orders back off from 5 minutes to 4 hours. Account and certificates are cached on disk, so restarts order nothing. Kubernetes mode is unchanged: cert-manager's HTTP-01 solver still routes as an HTTPRoute, and HTTPS listeners do not offer `acme-tls/1`.
- **Backends by DNS name** (`address: "app:8080"`). Every resolved address joins the pool, re-resolved every `dns_refresh_secs` (default 30). A failed lookup keeps the last addresses.
- `tests/standalone/acme-pebble-e2e.sh`: the ACME flow against Pebble on both network stacks.
- Crate versions follow the chart (0.2.12).

### Fixed

- A backend named by hostname was dropped without a warning: it produced no pool and its route returned 502. Unparseable endpoint addresses are now also logged in Kubernetes mode.
- Backend `weight` was ignored, so `weight: 3` and `weight: 1` split traffic 50/50. Unequal weights now split traffic in that ratio.
- Hot reload lost an edit made within 500 ms of the previous reload, and missed in-place writes on macOS (kqueue). The YAML is now watched by file and directory, with a trailing-edge debounce.
- A renewed certificate in its own directory (certbot's `live/<domain>/`) was not served until the YAML changed. Every `cert_file` and `key_file` is now watched.

## [0.2.11] - 2026-09-25

The first fleet's second list.

### Fixed

- **A key's budget override applied to every unit.** 0.2.9's `budget_limit` was one number read as tokens on token policies and as calls on call policies, so a token budget for an expert quietly lifted its MCP call cap. Keys now carry `token_limit` and `call_limit`, each applied only to policies of its unit. `budget_limit` is gone: a ledger that has one set logs the key's name at startup and stops applying it; set `token_limit` or `call_limit` instead.
- `/v1/limits` listed a policy only after its first budgeted request. Data planes now declare the policies in their config (`Budget.Declare`) within seconds of a config change and every minute, so a cap is listed as soon as it is configured, and one no data plane holds for ten minutes drops out.
- **Budgets let requests past a spent cap on pods that had been idle for that subject.** A pod decided from the global total it last heard, and refreshed it only after its own next spend; with traffic spread across pods (a few calls a minute, as agents make them) a pod could admit calls long after another pod had spent the budget. A counter not heard from within a sync interval now asks the ledger before deciding (bounded wait, 250 ms). Busy counters sync every second anyway and do not wait.
- The chart's webhook refusal default in the ledger template was `none` while `values.yaml` listed three kinds, so an upgrade that did not see the new values sent no refusal events; both now default to `model_not_allowed, tool_not_allowed, budget_exhausted`.
- Federated MCP requests copied the gateway's whole pool map each time; they borrow the snapshot now.

### Added

- **Budget and refusal events.** `aiGateway.ledger.webhook {url, secretName, thresholds, refusals}`: the ledger POSTs `budget.threshold` events when a subject crosses a threshold (default 80 % and 100 %, once per subject and window) and `refusal` events for the configured refusal kinds. At least once, from an outbox written in the same transaction as the row that caused the event; deduplicate on `id`; retried with backoff; signed with HMAC-SHA256 (`x-portus-signature`).
- **Trusted keys by tenant or label.** `auth.onBehalfOf.trustedKeys` takes `tenant/*` and `label:key=value` next to names, so a key a hub issues later is trusted without a route change. `*` alone is refused.
- **Key labels.** `labels` on `POST`/`PATCH /v1/keys` (replaced whole on PATCH), returned on keys, export rows (`key_labels`), by-key summary rows and events.
- **Export cursor.** `/export.jsonl?after_id=` pages by row id, never repeating or skipping a row when timestamps tie; `x-portus-next-after-id` names the next cursor.
- **Fallback model.** `AIUsagePolicy.onExhausted {fallbackModel, overflowTokens}` (token budgets): a spent budget sends the request to the fallback model instead of a 429, spending from a separate overflow allowance (default a tenth of the budget, `<policy>#overflow` in `/v1/limits`). Responses carry `x-portus-fallback-model`; rows record `rule: <policy>#fallback`.
- Crate versions follow the chart (0.2.11).

## [0.2.10] - 2026-09-24

### Added

- **MCP federation.** `AIProvider kind: mcp-federation` with `members: [{name, provider, path}]` puts several MCP servers behind one route with namespaced tool names. The gateway answers `initialize` (tools capability, merged instructions) and `tools/list` (every member's tools as `<member>.<tool>`) itself, routes `tools/call` by the prefix and strips it for the member, fans `notifications/*` and `DELETE` out, answers `ping` and the prompt/resource list methods locally, and refuses `GET` streams with 405. Every member's session travels inside the client's `Mcp-Session-Id` (`fed.<member>=<tag>.<id>;…`), pinned to the member endpoint that created it, so any gateway pod serves any request and no state is kept. Allow lists, budgets and usage rows use the namespaced name. A member that fails `initialize` fails the session start with JSON-RPC `-32004`; one that fails `tools/list` is left out and logged.
- Crate versions follow the chart (0.2.10).

## [0.2.9] - 2026-09-24

The rest of the first fleet's list: one budget per key, the effective limits without
reading Kubernetes, and tool restrictions for OAuth users.

### Added

- **Per-key budgets.** `POST`/`PATCH /v1/keys` take `budget_limit`, the key's own budget per window in the route policy's unit; it replaces `budget.tokens`/`budget.calls` for that key's counters (`per: Key`, and each user under it with `per: Subject`). Tenant and route counters stay shared. Ships in the key snapshot, so it applies within a second.
- **`GET /v1/limits`.** Every AIUsagePolicy the data planes have synced, with the current window's spent, limit and remaining per subject, and the keys with a budget of their own. Data planes now send the policy's shape (limit, unit, per, fail-open, the subject's effective limit) with each budget sync; a policy appears after its first budgeted request.
- **Tools by group for OAuth users.** `AIRoute.auth.jwt.toolsByGroup {group: [tools]}` (and `groupsClaim`, default `groups`): a subject may call the union of the tools its groups grant and the tools its `toolsClaim` lists. With a map in force, a subject granted nothing may call no tool, so dex users are restricted per tool without a Portus key.
- Crate versions follow the chart (0.2.9).

## [0.2.8] - 2026-09-24

What the first fleet asked for after a week on 0.2.5–0.2.7: who is behind a call, richer
usage data, and key changes without restarts.

### Added

- **Who is behind a call.** `AIRoute.auth.onBehalfOf {header, trustedKeys}`: a caller holding one key for many users (a hub, an orchestrator) names the user it acts for in `x-portus-on-behalf-of` (or the configured header). The gateway records that user as the row's `subject` (the key stays on the row as the one that vouched, `on_behalf_of` repeats the name) and strips the header before forwarding. Only keys listed in `trustedKeys` (`name` or `tenant/name`) are believed; from any other key the header is ignored, so an agent cannot claim to be someone else.
- **Per-user limits.** `AIUsagePolicy.budget.per: Subject` keeps one counter per user under the key that vouched for it (else per key or OAuth subject).
- **Keys change in place and expire.** `PATCH /v1/keys/{id}` edits tenant, name, `allowed_models`, `allowed_tools` or `expires_in_secs` (0 clears); the plaintext keeps working and the data planes get the change within a second, so a policy change needs no new key and no pod restart. `POST /v1/keys` takes `expires_in_secs`; the ledger revokes expired keys within a minute and the data planes refuse them at the second. Rotation grace: issue the new key, give the old one an expiry.
- **Usage data with shape.** `GET /v1/summary?by=key|subject|model|tool|tenant|route` groups totals; every row breaks refusals down by reason (`refused_unauthenticated`, `refused_model_not_allowed`, `refused_tool_not_allowed`, `refused_budget_exhausted`), counts `upstream_errors` (5xx from the provider) and sums wall time and time to first byte (`duration_micros_total`, `first_byte_micros_total`, `first_byte_samples`). `GET /v1/series?bucket_secs=&by=` gives the same per epoch-aligned time bucket for charts and spike detection.
- **Correlation.** Every AI response carries `x-portus-request-id` (the ledger row's id, 16 hex); a client may send its own id in that header and finds it on the row as `client_request_id`.
- **Refusal rules.** Rows carry `rule`: the AIUsagePolicy that refused (`namespace/name`) or `key`/`jwt` for an allow list.
- **Rows carry** `first_byte_micros`, `on_behalf_of`, `rule`, `client_request_id` next to the existing fields; the ledger migrates existing files.
- **`AIRoute` rules take `urlRewrite`** with the shape of HTTPRoute's URLRewrite filter (`ReplaceFullPath`, `ReplacePrefixMatch`), for servers that live at `/mcp` or `/` behind a route matched elsewhere.

### Fixed

- **Tool allow lists were not enforced on path-only MCP rules.** The request body was scanned only when a rule on the host matched on a body field (`model`, `method`, `tool`); an MCP route with plain path rules never read the body, so `allowed_tools` was never applied, `tools/call` rows carried no tool name and call budgets reserved without a JSON-RPC id. Every route backed by an AIProvider now reads the body. Found by the first fleet: a key with an allow list could call every tool on a production server.
- Crate versions follow the chart (0.2.8).

## [0.2.7] - 2026-09-23

### Fixed

- **The ledger's usage reads need the admin token.** `/export.jsonl` (every request row with key id, tenant and subject) and `/v1/summary` answered without authentication; only `/v1/keys` was protected. Both now require the bearer token like the key API, `/metrics`, `/healthz` and `/readyz` stay open, and `aiGateway.ledger.openReads: true` (`LEDGER_OPEN_READS`) restores the old behaviour on purpose. Reported by the first fleet on 0.2.5.
- Crate versions follow the chart (0.2.7).

## [0.2.6] - 2026-09-23

### Fixed

- **The config-stream certificate always names the ledger.** It was only added when `aiGateway.enabled` was set at first install; enabling the AI gateway later on a Secret regenerated without it left the data planes unable to reach the ledger over TLS, so no key snapshot arrived and every key was refused with a 401 that looked like a bad key. The data plane now says so in its log (once), and the ledger watcher's warning names the likely cause.
- Docs: upgrade with values in a file, not `--reuse-values`/`--reset-then-reuse-values`; the reuse flags ignore new chart defaults and, after a failed revision, dropped `aiGateway.enabled` on a real install.
- Crate versions follow the chart (0.2.6).
- **Streamed provider responses were not metered when the client asked for compression.** SDKs send `Accept-Encoding: gzip`, Anthropic compresses SSE streams (small JSON replies stay plain), and the usage tracker read the raw bytes, so streamed calls were recorded with no tokens and no budget spend. AI routes now forward `Accept-Encoding: identity` to the provider; a provider that compresses anyway is recorded without tokens and logged once. Found by the first fleet on 0.2.5 (18 requests, zero tokens).

## [0.2.5] - 2026-09-23

### Added

- **MCP gateway.** `AIProvider` accepts `kind: mcp` (a Model Context Protocol server over Streamable HTTP). `AIRoute` matches gain `method` (the JSON-RPC method) and `tool` (`params.name` of a `tools/call`), read from the body like `model` and `stream`. Keys carry `allowed_tools` (exact or `prefix.*`) next to `allowed_models`; `AIUsagePolicy.budget.calls` counts requests instead of tokens (`x-portus-calls-remaining`). Sessions stay on the server pod that created them: the `Mcp-Session-Id` a client receives carries the gateway's tag for that endpoint in front of the server's id, and the tag picks the endpoint on every later request (`AIProvider.sessionAffinity`, default `header` for `mcp`; nothing shared between gateway pods, the server sees only its own id); `proxy_mcp_session_rehomed_total{provider}` counts sessions a server no longer knew. MCP refusals are JSON-RPC errors: 401 for a missing or unknown key, 200 with `-32002` (tool not allowed) or `-32003` (budget spent, with `Retry-After`) echoing the request's `id`, so clients keep their session. Usage rows for MCP carry the method and tool where LLM rows carry the model.
- **OAuth on AI routes.** `AIRoute.auth.jwt {issuer, audience, tenantClaim, toolsClaim}` accepts bearer JWTs from one issuer in place of a Portus key. The ledger fetches each issuer's JWKS (`aiGateway.jwt.issuers`; OpenID discovery, `/keys` fallback) every five minutes and ships it in the key snapshot; the data plane verifies tokens locally and caches them by hash until they expire. Tenant and MCP tool list come from claims; the subject id is derived from `(issuer, sub)`. A request without a valid token on such a route gets a 401 with `WWW-Authenticate: Bearer resource_metadata="…"`, and the host publishes the RFC 9728 metadata (host-level and per path) with `scopes_supported` (`auth.jwt.scopes`), so claude.ai connectors and Claude Code can start the login from the gateway.
- Usage rows and the summary carry the subject's tenant and name, so OAuth subjects (no key row) are named too.
- An `AIProvider` whose `url` names a Service in the cluster (`name`, `name.ns.svc`, `name.ns.svc.cluster.local`) takes the Service's ready pod endpoints from the EndpointSlice watcher instead of resolving the ClusterIP, so session affinity, health checks and outlier ejection see pods.
- Crate versions follow the chart (0.2.5).
- `docs/ai-gateway.md`: field reference for the three AI CRDs, the key API, refusal shapes and the MCP transport handling. `deploy/examples/ai-gateway/mcp.yaml`.

### Changed

- The ledger's `api_keys` table gains `allowed_tools` (migrated in place on start); `AiBudget` on the wire carries `limit` and `unit` instead of `tokens`.

## [0.2.4] - 2026-09-23

### Added

- **AI gateway** (opt-in, `aiGateway.enabled: true`). Three CRDs turn a Gateway into a front for LLM providers while clients keep speaking the provider's native API: `AIProvider` (an upstream such as the Anthropic Messages or OpenAI chat API, its credential in a Secret), `AIRoute` (matches on request body fields such as `model` and `stream` as well as path and headers, rewrites `Host`, swaps the client's key for the provider's) and `AIUsagePolicy` (a token budget per key, tenant or route over an hourly, daily or monthly window). The data plane scans the JSON body with a streaming top-level scanner (8 MiB cap, 413 above it), meters input, output and cache tokens from JSON and SSE responses of both dialects, and enforces `requireApiKey` locally from a key snapshot. Refusals are shaped like the provider's own errors (401 `authentication_error`, 403 `permission_error`, 429 with `Retry-After` and `x-portus-tokens-remaining`). Needs the Rama network stack.
- **`portus-ledger`**, the AI gateway's companion service (image `ghcr.io/portus-gateway/ledger`, deployed by the chart when `aiGateway.enabled`). It issues and imports API keys (hashes only, streamed to the data planes as versioned snapshots), keeps budgets as a shared counter the data planes sync every second, and stores usage records in SQLite (`/export.jsonl`, `/v1/summary`, `/v1/keys` behind a chart-generated admin token, Prometheus `/metrics`). The data plane never calls it on the request path. Example manifests under `deploy/examples/ai-gateway/`.
- Ordinary policies (rate limits, timeouts, retries, CORS, IP allow lists, body size limits, …) accept `targetRef.kind: AIRoute`.

### Changed

- **Rama is the release network stack.** `dataplane.networkStack` defaults to `rama`; the release image carries both stacks and `networkStack: pingora` still selects Pingora at run time. Gateway API v1.6.2 conformance 130/130 on the release image with the stack unset. Against Pingora on the same core, machine and pods, Rama was 3–31 % ahead on every payload rung and used 2–2.6× less memory (single round, 2026-09-15); three-round medians follow in 0.2.5.
- **Rama pods drain on SIGTERM.** New connections stop being accepted, `/readyz` answers 503, idle keep-alive connections close, requests in flight finish, then the pod exits 0 (exit 1 after `PORTUS_DRAIN_SECONDS`, default 25). The provisioner sets `terminationGracePeriodSeconds: 30` (was 5).
- The Rama stack applies `RequestBodySizeLimitPolicy` to streaming request bodies too: a chunked body that crosses the limit answers 413 and closes the connection instead of being forwarded.
- Crate versions follow the chart (0.2.4).
- **The data plane is split into a network-stack-independent core and a stack adapter.** `crates/portus-dataplane-core` holds everything that is not speaking HTTP on a socket: the config stream and standalone loader, route matching, policies (auth, rate limits, circuit breakers, CORS, outlier ejection), the endpoint pools with active health checks, TLS material and hot reload, the SNI mux and the L4/UDP proxies, metrics and readiness. `crates/portus-dataplane` is the binary: the Pingora `ProxyHttp` implementation, server assembly and Pingora's view of the core's TLS material. The endpoint pools no longer come from `pingora-load-balancing`; the core's own round-robin pool reproduces its semantics (endpoints start healthy, ready = healthy and enabled, health flips after a run of `healthyThreshold` / `unhealthyThreshold` checks, a check is a `GET` that must answer `200`). Nothing changes for operators.
- **Request decisions live in the core.** `portus-dataplane-core::plan::plan_request` makes every pre-backend decision (listener isolation, misdirected requests, redirects, CORS, IP filters, body limits, authentication, weighted backend choice, timeouts, rewrites, mirrors, rate limits, circuit breakers, connection limits) once per request from stack-neutral request facts; a network stack only extracts the facts, writes the reply or forwards as planned. Request matching no longer depends on the `http` crate's header and method types.
- **Rama stack** (`cargo build --features rama`, image `DATAPLANE_FEATURES=rama`, the default for both): the same core on [Rama](https://github.com/plabayo/rama) 0.4, selected at run time with `dataplane.networkStack=rama`. Passes Gateway API v1.6.2 conformance 130/130 (all five profiles) as of 2026-09-15; WebSocket upgrades are spliced, and requests that arrive over HTTP/2 forward their `:authority` as `Host`.
- **`dataplane.networkStack`** (`PORTUS_NETWORK_STACK`) names the stack the pods serve on; a value the image does not carry fails the pod at start with a log line naming it.

## [0.2.3] - 2026-09-12

### Changed

- **Dataplane worker threads are no longer capped by the CPU request.** The provisioner used to set `DATAPLANE_THREADS` from `dataplane.resources.requests.cpu` (2 threads for the 2-CPU bench pods), so under load a pod could not use spare cores even though it has no CPU limit. The dataplane now sizes its worker pool from the cgroup CPU limit if one is set, else the node's CPU count; `dataplane.threads` sets it explicitly. The health and metrics services run one thread each instead of a full pool.
- **Access log off by default.** Every request was logged at `info` on the chart's default log level, one formatted line per request per pod. It is now behind `dataplane.accessLog` (`PORTUS_ACCESS_LOG`) on its own `portus_dataplane::access` target, default off.
- The upstream keepalive pool cap no longer grows with the thread count: Pingora multiplies the per-thread size by the threads, so the per-thread value is now `2048 / threads` (floor 64) and a pod keeps about 2,048 idle upstream connections whatever its thread count.
- **Local benchmarking moved off Docker Desktop** to an apple/container machine (`deploy/machine/`): a Kata guest kernel rebuilt with the Kubernetes networking options, an Ubuntu + systemd + k3s rootfs, images built with nerdctl straight into the cluster, a stable node identity, and pods at MTU 65485. `make … PLATFORM=machine` (also `PLATFORM=colima`; `k3d` stays the default). New fortio-driven `bench-traffic-fortio` / `bench-latency-fortio` targets. README performance tables are now the three-round interleaved run on that machine (`benchmarks/head-to-head-machine-2026-09-11.md`); the Docker Desktop 0.2.2 head-to-head stays as the previous record.
- **HTTP/2 flow-control windows: 1 MiB per stream, 4 MiB per connection**, downstream (h2c and TLS listeners) and upstream (gRPC and h2c backends), instead of the h2 crate's 64 KiB, which made large responses window-bound.

## [0.2.2] - 2026-09-10

### Changed

- **Pingora 0.9.0.** `pingora-core`, `pingora-proxy`, `pingora-http` and `pingora-load-balancing` move from 0.8.1 to 0.9.0 (reworked connection pooling with a sharded pool and a real global LRU, HTTP/1.1 downstream pipelining, configurable HTTP/2 windows, per-listener socket buffers, hop-by-hop header sanitisation on upstream requests, stricter request-target validation). The vendored `pingora-core` patch was rebased: upstream now honours per-peer CA bundles in the rustls connector and offers `Acceptor::from_server_config`, so those parts of the patch are gone; what remains is the hand-off listener, the per-connection `ServerConfig` chooser for frontend mTLS, the SNI in `SslDigest`, SAN-constrained upstream verification and the stricter HTTP/1.1 request parser (18 files, ~600 changed lines against pristine 0.9.0).
- Prometheus moved out of `pingora-core`; the dataplane's `/metrics` service comes from `pingora-prometheus`.
- **Route propagation 23 ms, was 28 ms.** The compile loop's quiet period drops from 10 ms to 2 ms (`COMPILE_QUIET`); the 100 ms cap on a continuous burst is unchanged. Measured with the gateway-api-bench probe over 200 routes, two interleaved runs each: 28.0 / 27.6 ms mean per route on 0.2.1, 23.0 / 22.2 ms with this change.
- **The controller no longer reconciles a Gateway API object because of its own status write.** Every status patch came straight back on the kind's watch as an update and cost a second reconcile that found nothing to do (about two Gateway reconciles per route event in the attached-routes bench). Watches on Gateway API kinds now pass an update through only when `metadata.generation`, labels, annotations or the deletion timestamp changed; status-only updates are dropped before the reconciler while the cached copy the reconcilers read still receives every event. Attached-routes bench, 100 routes added and removed: HTTPRoute reconciles 401 → 201, Gateway reconciles 513 → 308, on the same box minutes apart. Core kinds (Service, EndpointSlice, Secret, ConfigMap, Namespace) are unfiltered because the API server does not maintain `generation` for them. Tests: `spec_changes_drops_status_only_applies_and_keeps_spec_changes`, `spec_changes_keeps_metadata_changes_and_deletes`.
- Crate versions follow the chart (0.2.2).
- Gateway API v1.6.2 conformance on the rebased build: 130/130 across all five profiles (after the connection-reuse fix below).

### Fixed

- **A BackendTLSPolicy cannot borrow another policy's verified connection.** Pingora keys its upstream connection pool by address, scheme, SNI, client cert and the verify flags, but not by the CA bundle or the required SANs. Two routes to the same backend pods and hostname with different `BackendTLSPolicy` CAs therefore shared pooled connections, and a request under the mismatched policy could ride a connection verified by the valid one instead of failing. Found by the rebased build on `BackendTLSPolicy` (mismatched cert) and `BackendTLSPolicySANValidation` (3 mismatched-SAN cases) returning 200; the reuse hash now covers the CA certificates and the required SANs. Tests: `reuse_hash_separates_peers_with_different_ca_bundles`, `reuse_hash_separates_peers_with_different_required_sans`.
- The dataplane's Prometheus endpoint listened on `127.0.0.1:9090`, unreachable from a scraper despite the pods' `prometheus.io/*` annotations. It now listens on the pod address.

## [0.2.1] - 2026-09-10

### Changed

- **Route changes propagate in milliseconds, not 105 ms.** The compile loop's 100 ms debounce was leading-edge: every wake slept the full window before compiling, so a single HTTPRoute took ~105 ms to reach the data plane (the sub-millisecond figures in the 2026-09-06/07 reports were an artifact of a catch-all route attached during the probe). It is now trailing-edge: an idle loop compiles at once and only writes that follow a compile within the window wait for the next one, so a burst still coalesces. Test: `compilation_loop_compiles_at_once_when_idle_and_batches_a_burst`.
- **`Programmed` no longer flaps on every recompile.** A Gateway whose data planes still run the previous slice stays `Programmed=True` for `PROGRAMMED_GRACE` (10 s) after a recompile; it goes False only if no data plane applies the new slice within that window (a check the compile loop schedules) or its data planes leave. `Event::Programmed` is published only when the answer moves, so a route change no longer costs a Gateway status write and a wake of every policy reconciler (the attached-routes bench wrote status 417 times for 100 routes, 146 before the event-driven controller). Tests: `programmed_survives_a_slice_change_while_the_data_plane_catches_up`, `programmed_lapses_when_the_grace_window_passes`, `programmed_events_fire_only_when_the_answer_moves`.

### Fixed

- **A failed status write is retried.** Every route and policy reconciler swallowed a failed status patch with "will retry on next reconcile"; since reconciles are event-driven, nothing scheduled that next reconcile, so an API-server stall left the object without status until something else changed. Seen once in conformance (`TCPRouteParentRefAttachAll`: a 15 s API stall, then 60 s with no `Accepted`). The failure now returns an error and the registry requeues in 30 s, as `BackendTLSPolicy` already did.

## [0.2.0] - 2026-09-08

### Added

- **Installable from GHCR.** A `vX.Y.Z` tag runs `.github/workflows/release.yml`: native `linux/amd64` and `linux/arm64` builds of `ghcr.io/portus-gateway/controller` and `ghcr.io/portus-gateway/dataplane` (pushed by digest, joined into one manifest list under the version tag and `latest`), the Helm chart pushed to `oci://ghcr.io/portus-gateway/charts/portus-gateway`, and a GitHub release with the install commands. The chart defaults to those images with the tag defaulting to its `appVersion`, so `helm install portus oci://ghcr.io/portus-gateway/charts/portus-gateway --version 0.2.0` is the whole install after the Gateway API CRDs.
- **mTLS on the config stream works out of the box.** With `grpcTls.enabled` (the default) and no `grpcTls.secretName`, the chart generates a CA and a controller certificate (SANs for every form of the controller Service name, 10 years) into `<release>-grpc-tls` and reuses it on upgrade via `lookup`; the former `fail` guard is gone. Because a pod can only mount Secrets from its own namespace, the provisioner now copies the three TLS keys into a Gateway-owned Secret next to each dataplane Deployment (`desired_tls_secret`; unrelated keys are not copied) and the Deployment mounts that copy. A change to the source Secret re-provisions every Gateway. `make deploy` runs the mTLS path too; `grpcTls.enabled=false` remains the plaintext opt-out. The controller learns its namespace from `PORTUS_NAMESPACE` (downward API).
- **Event-driven controller, no timed requeues.** Every reconciler now returns `await_change`; the one poll left is a Gateway whose dataplane ClusterIP is not yet reachable (1 s, kube-proxy has no event). The store gained a dependency event bus (`ConfigStore::events`, `Event`): a reconciler publishes after writing the store, and only when the state changed, and `triggers` maps each event to the objects whose status depends on it (routes ← parents/Services/ReferenceGrants/Namespace labels; Gateways ← class/routes/ListenerSets/acks/grants/labels; ListenerSets ← parent/siblings/routes; policies ← acks/siblings). Cross-kind Kubernetes `watches` were the previous mechanism and could run the dependent before the dependency's reconciler had written the cache, which the 5 s requeues papered over. The compile loop lost its 5 s safety tick (`Notify` permits make it unnecessary), `insert_and_notify` writes and wakes only on change, EndpointSlice updates with an unchanged ready set no longer recompile, and routes bound only to other implementations' Gateways are no longer stored or compiled. Programmed acks are per Gateway (`Event::Programmed`).
- **Deletions are watched, not polled.** `Controller::new` only reconciles applied objects; a delete produced no reconcile request, so the runtime never reported `ObjectNotFound` and store eviction relied on the next timed requeue finding the object gone. Every controller is now built by `registry::controller`, which feeds `Controller::for_stream` a `touched_objects` watch (deletes included), so a deleted route, policy or Gateway leaves the store the moment the watch reports it (the 120 s prune remains a safety net, not the mechanism).
- **Deterministic compile.** Effective hostnames were collected in a `HashSet`, so a route with several hostnames produced a different `CompiledConfig` fingerprint on every compile; each "new" config flipped a Gateway's `Programmed`, and because the listener's programmed flag was stored in the Gateway's state, the flip woke the compiler again (one Gateway at ~30 reconciles/s and 4,900 config versions in one conformance run). Hostnames are now ordered and `programmed` is derived when status is written, not stored. Regression test: `compile_is_deterministic_for_multi_hostname_routes`.
- **Disk guard.** `make disk-check` (run by every image build/import target) refuses to start below `DISK_MIN_FREE_GB` (20); `make disk-report` shows host, `Docker.raw`, Docker and k3d-node usage; `make disk-prune` removes our image tags the chart is not configured to run (host and k3d node), dangling images and BuildKit records unused for three days. A full disk had corrupted Docker's store and the k3s datastore four times; the k3d node alone held 26 GB of imported images that nothing ever removed.
- **Passive outlier ejection in the data plane** (`outlier.rs`). A connect failure takes the endpoint out of its pool at once; five 5xx responses in a row do the same. Ejections last 10 s, growing with each repeat up to 5 min, and the count decays after 5 min of good behaviour; the last ready endpoint of a pool is never ejected. Implemented on the load balancer's enable flag, so it composes with `HealthCheckPolicy`. `proxy_upstream_ejections_total{service}` counts ejections. In the gateway-api-bench backend-failover test this took the error rate during a single-endpoint outage from 20 % to 0.03 % (12 of 44,120) with no policy attached.
- **HTTPRoute `rules[].retry`** (`HTTPRouteRetry`, Gateway API v1.6): an upstream response whose status is in `codes` is discarded and the request replayed, up to `attempts` more times (default 1); the last attempt's response is passed through, and statuses not listed are never retried. Implemented in the dataplane's `upstream_response_filter` as a retryable Pingora error, so no client bytes are written before the decision. A rule-level retry takes precedence over a `RetryPolicy` attached to the route. Standalone YAML gains `retries.codes`. Claims `HTTPRouteRetry` (`HTTPRouteRetryBackoff` / `...ConnectionError` are not claimed; `backoff` is accepted and stored).
- **UDPRoute / GATEWAY-UDP profile.** `UDPRoute` (`gateway.networking.k8s.io/v1`) attaches to `UDP` listeners with the TCPRoute semantics (bind by `sectionName`, `port`, both, or every UDP listener; weighted backendRefs with weight 0 receiving nothing; oldest route wins when several bind one listener while all stay `Accepted` and are counted in `attachedRoutes`; `ResolvedRefs` reasons `BackendNotFound` / `RefNotPermitted`; `NotAllowedByListeners` for TCP/TLS listeners). One reconciler (`reconcilers/l4_route.rs`, generic over the `L4Route` trait) and one compiler path (`compile_l4_routes`) serve TCPRoute and UDPRoute. The per-Gateway Service and pod expose UDP listeners as `protocol: UDP` ports. The dataplane gains a UDP path (`udp_proxy.rs`, Pingora has none): the listener manager binds one `UdpSocket` per UDP listener port and each client gets a session to a weighted-round-robin backend whose replies come back from the Gateway address; sessions end after `UDP_IDLE_TIMEOUT_SECS` (default 60 s) idle. Claims `UDPRoute`; all nine upstream UDPRoute tests pass.
- **mTLS.** Frontend: `Gateway.spec.tls.frontend` (`default.validation` and `perPort[].tls.validation`) makes HTTPS listeners request and validate client certificates against CA bundles from ConfigMaps (`ca.crt`), mode `AllowValidOnly` (default) or `AllowInsecureFallback` (certificate requested, connection accepted without a valid one; surfaced as the Gateway condition `InsecureFrontendValidationMode=True/ConfigurationChanged`). An unresolvable CA reference sets the listener `ResolvedRefs=False` (`InvalidCACertificateRef` / `InvalidCACertificateKind` / `RefNotPermitted`) and, when no CA is usable, `Accepted=False/NoValidCACertificate`; HTTP listeners are unaffected. The data plane builds one rustls `ServerConfig` per validating port and the patched Pingora picks it per connection from the accepted socket's local port (`TlsSettings::from_config_chooser`, tokio-rustls `LazyConfigAcceptor`). Backend: `spec.tls.backend.clientCertificateRef` (a `kubernetes.io/tls` Secret) is presented to TLS backends by every route of that Gateway; the Gateway reports `ResolvedRefs` (`InvalidClientCertificateRef` / `RefNotPermitted` on failure). Claims `GatewayFrontendClientCertificateValidation`, `GatewayFrontendClientCertificateValidationInsecureFallback` and `GatewayBackendClientCertificate`.
- Claimed `GatewayInfrastructurePropagation` (generated Deployment/Service/pods carry `gateway.networking.k8s.io/gateway-name` plus the Gateway's `infrastructure.labels/annotations`) and `GatewayAddressEmpty` (a `spec.addresses` entry with a supported type and no value is assigned by the provisioner). Unsupported address types are rejected with `UnsupportedAddress`, fixed values with `AddressNotUsable`. `GatewayAddress.value` is now optional in our types: a Gateway with an empty-value address used to be undeserialisable and would have broken the Gateway watch.
- `dataplane.mode` defaults to `PerGateway`; `make deploy` deploys it on k3d (ClusterIP, one replica per Gateway) and `make deploy-legacy` keeps the shared DaemonSet flow for host-side suite runs. GitHub Actions workflow runs unit tests, clippy and the in-cluster conformance suite on k3d.
- All Dockerfiles (controller/dataplane dev + release, conformance runner) use BuildKit cache mounts for the cargo registry, git checkouts and per-binary `target/` (Go module and build caches for the runner), so a code change rebuilds only the crates that changed instead of the whole dependency graph.
- **Per-Gateway dataplane provisioning** (`dataplane.mode`: `Legacy` | `Shared` | `PerGateway`). In `PerGateway` mode the controller owns a dataplane Deployment, Service and PodDisruptionBudget per Gateway (ownerReferences → garbage-collected with it, `spec.infrastructure.labels/annotations` propagated), each dataplane receives only its Gateway's config, and `status.addresses` reports the Service's LoadBalancer ingress (ClusterIP while pending). `Shared` keeps one fleet but still gives every Gateway its own Service and address. Template from `PORTUS_DATAPLANE_*` controller env (rendered by the chart).
- **In-cluster conformance runner** (`make conformance-image && make conformance-run`): the Go suite compiled into an image and run as a Job with cluster-admin, so Gateway addresses only need to be pod-reachable. Report extracted to `tests/conformance/conformance-report.yaml`. Host-side runs set `CONFORMANCE_SHARED_ADDRESS=true` and skip `HTTPRouteMultipleGateways`; the in-cluster run has no skips.
- Gateway API **v1.6.2** conformance suite and CRDs (from v1.5.1). New `GATEWAY-TCP` profile support: TCPRoute is served as `v1`, parentRefs bind by `sectionName`, `port`, both, or neither (all TCP listeners), weighted backendRefs (weight 0 = no traffic), oldest-route-wins when several TCPRoutes bind one listener (all stay `Accepted`, `attachedRoutes` counts them), and `ResolvedRefs` reasons `BackendNotFound` / `RefNotPermitted`, `Accepted` reasons `NotAllowedByListeners` / `NoMatchingParent`.
- The dataplane L4 proxy binds TCP and TLS listener ports dynamically from the compiled config (and releases them), so Gateways on new ports no longer need a pod restart; `dataplane.extraTcpPorts` opens them on the Service.
- Gateway `Accepted` condition follows the spec: `ListenersNotValid` when any listener is rejected (status False when none is accepted) and `InvalidParameters` for an unknown `infrastructure.parametersRef`.
- Controller handles SIGTERM (what Kubernetes sends) and releases its leader Lease on shutdown, so the successor acquires it immediately instead of waiting up to 15s for expiry.
- Idle-based L4 session timeout (`L4_IDLE_TIMEOUT_SECS`, default 3600s) replacing the fixed one-hour session cap that cut long-lived TLS passthrough / TCPRoute connections (MQTT on 8883, databases) regardless of activity.
- Bounded HTTP/2 server settings (100 concurrent streams, 64 KiB header list) on the h2c and HTTPS listeners.
- `proxy_routes_loaded`, `proxy_endpoints_loaded` and `proxy_watcher_errors_total` are now populated (they were registered but never updated).
- RetryPolicy status discloses that `gateway-error` retries apply to upstream connection failures only.
- SNI-based TLS certificate selection for multiple HTTPS listeners, enabling distinct certificates per hostname on the same port.
- Per-client-IP rate limiting (SEC-10) with configurable burst and sustained request thresholds.
- Trusted proxy CIDR configuration (SEC-11) for accurate client IP extraction from X-Forwarded-For headers.
- Query parameter `RegularExpression` matching support for HTTPRoute.
- Event-driven ConfigStore with `insert_and_notify` / `remove_and_notify` for immediate recompilation on resource changes.
- Controller health probes -- readiness probe returns 503 until the first config is successfully compiled.
- Six new policy CRDs: RateLimitPolicy, CircuitBreakerPolicy, ConnectionPolicy, BasicAuthPolicy, APIKeyAuthPolicy, CORSPolicy. Wired through the full pipeline (reconcilers, compiler, proto, dataplane enforcement).
- Criterion benchmarks for route matching hot paths.
- Benchmark results comparing Portus against Envoy Gateway, Kong, kgateway, Traefik, Istio, Cilium, and Nginx Gateway Fabric.
- Local profiling tooling (flamegraphs, CPU profiles).

### Changed

- Proto `TcpProxyRoute` is `L4ProxyRoute`, used by both `CompiledConfig.tcp_proxy_routes` and the new `udp_proxy_routes`; the dataplane no longer falls back to the singular `backend_service`/`backend_port` fields when `backends` is empty. Generated Service/container port names are `tcp-<port>` / `udp-<port>` (were `port-<port>`) and `BOUND_PORTS` lists `port/PROTOCOL`. The Gateway address reachability probe targets the first TCP port and is skipped for UDP-only Gateways. `CONFORMANCE_TCP` is gone: the runner always claims every profile (HTTP, GRPC, TLS, TCP, UDP).

- Controller wiring is a registry (`crates/portus-controller/src/registry.rs`): every kind goes through one `spawn` that owns the error policy (404 evicts the object from the store, anything else requeues in 30 s), `ObjectNotFound` eviction, per-kind reconcile timing (`/metrics` on the controller's health port: `portus_controller_reconciles_total`, `_errors_total`, `_duration_seconds_{sum,max}` by kind, slow reconciles logged) and returns the reflector store the prune task reads. The 25 per-kind `error_policy_*` functions and the hand-written `for_each` loops are gone; `main.rs` went from 1648 to 810 lines. The ConfigMap reconciler no longer LISTs BackendTLSPolicies to re-trigger them: the policy controller watches ConfigMaps, and the Gateway controller watches the CA ConfigMaps and client-cert Secrets it references, through `registry::cache_then`, which caches the watched object in the store before fanning out so the dependent reconcile never sees stale data (the ConfigMap controller runs on its own schedule).

- The dataplane binds every Gateway listener port dynamically from the compiled config (HTTP, HTTPS, TLS and TCP alike) and hands HTTP/HTTPS connections to Pingora's services in-process on the original socket. Ports 80 and 443 are no longer special-cased, `EXTRA_HTTP_PORTS`/`HTTP_PORT` are gone, and a listener on a new port is serving within a second of the controller programming it. The SNI decision is scoped to the TLS listeners of the port the connection arrived on.
- Every compiled route, listener, TLS passthrough and TCP route carries its owning Gateway (`gateway_namespace`/`gateway_name`; ListenerSet listeners resolve to their parent Gateway). A data plane that names its Gateway in `ConfigRequest` receives only that Gateway's slice (`compiler::scope_config`) with the slice's own fingerprint, and `Programmed` on a Gateway is judged against the slice a dedicated data plane reports (`ConfigStore::is_programmed_for`). Groundwork for one dataplane Deployment per Gateway.
- Config identity is a content fingerprint, not a controller-lifetime counter. `CompiledConfig.fingerprint` (order-independent hash) travels with every push; the data plane applies whenever the fingerprint differs from what it runs and treats an identical fingerprint as a heartbeat, so controller restarts or a second controller instance never wedge a data plane and identical recompiles are not re-applied. `version` remains as an informational generation.
- Real Programmed ACKs: a new `ReportApplied` RPC lets each data plane report the fingerprint it applied; `Gateway`/policy `Programmed` is now true only once a data plane runs the current compiled config (previously it flipped as soon as the controller had compiled anything, and policies could only learn about applied configs on reconnect).
- Programmed changes re-trigger Gateway reconciliation through a kube-runtime trigger stream (`reconcile_all_on`) instead of patching a `portus-gateway/programmed-trigger` annotation onto every Gateway.
- `crates/pingora-core-patch` is a workspace member so `cargo test --workspace` and `cargo clippy` cover the patched Pingora too. Upstream lints that the patch does not touch are allowed in-source; `test_req_header_no_eos_empty_data_with_eos` is ignored (fails identically on pristine 0.8.1 with h2 ≥ 0.4.19).

- Helm: controller Deployment uses `strategy: Recreate` with a 20s termination grace period. RollingUpdate deadlocked a leader-elected singleton (new pod waits for the Lease the old pod holds; the old pod is never terminated because the new one never becomes Ready).
- `make gateway-api-crds` and the deployment guide pin the Gateway API CRD bundle to v1.5.1, matching the conformance suite in `tests/conformance/go.mod` (`latest` had moved to v1.6.x and the suite refused to start).
- L4 sessions ended by a peer hanging up (broken pipe, reset) log at debug instead of warn.
- Toolchain: MSRV 1.98, container base image `rust:1.98-alpine`; crates inherit `rust-version` from the workspace.
- Dependencies: pingora 0.8.1 (patch crate rebased), kube 4.2 / k8s-openapi 0.28, tokio 1.53, rustls 0.23.43, hashbrown 0.17, prometheus 0.14, rand 0.10, rcgen 0.14, `serde_yaml_ng` replaces the unmaintained `serde_yaml`; `x509-parser` unified on 0.18.
- Controller prune task reads each controller's reflector store instead of LISTing ~20 resource kinds from the API server every cycle; ListenerSets and ConfigMaps are now pruned too.
- Compilation loop skips its periodic recompile when nothing changed (dirty flag set by `notify_change`).
- Dataplane `LoadBalancer`s are reused across config applies when the endpoint set and health-check config are unchanged, preserving health-check state and round-robin position.
- TLS certificate hot-reload is notification-driven instead of a 500 ms poll.
- BackendTLSPolicy lookup happens once in `request_filter` (no second snapshot load or allocation in `upstream_peer`); SNI is borrowed rather than cloned per TLS request; weighted-backend counter is thread-local; per-IP rate limiter takes a shard read lock on the hot path.
- `RetryPolicy` CRD `retryOn` enum drops the never-supported `5xx` value.
- Removed dead code: legacy CRD-mirror types and route builders are test-only, unused compiler helpers and duplicate cert-expiry helper deleted; clippy is clean with `--all-targets`.
- Replaced `env_logger` with `tracing-subscriber` to eliminate global mutex contention in the logging path. Measurable throughput improvement under load.
- Switched to `hashbrown::HashMap` in the dataplane for faster route lookups.
- O(1) exact path matching via HashMap -- prefix matching still uses sorted-prefix scan, but exact matches no longer search linearly.
- Upstream idle timeout and TCP keepalive on backend connections for connection reuse across requests.
- DashMap snapshots taken at `compile_config` entry to bound lock hold time during compilation.
- Pre-indexed policies for O(1) route-target lookup in `apply_policies`.
- Eliminated redundant second `http_routes` pass during backend namespace indexing.
- Zero-clone config change detection via order-independent hashing.
- Migrated all reconcilers to `insert_and_notify` / `remove_and_notify` pattern, replacing manual compile triggers.
- Bumped MSRV to 1.93.

### Removed

- `tools/config-server` (served a `CompiledConfig` no dataplane can consume without a Gateway name; excluded from the workspace since the single-model cut) and the dead `cmd/proxy` workspace exclusion. The provisioner no longer sets `BOUND_PORTS` on dataplane pods (nothing read it; ports come from the config stream). Bench targets no longer scale a `component=proxy` Deployment or flip a shared proxy Service that no longer exist.

- The `Legacy` and `Shared` dataplane deployment modes, the dataplane DaemonSet/Service/PDB/ServiceAccount chart templates, `controller.gatewayAddress`, `dataplane.mode`, the static port lists (`httpPort`, `httpsPort`, `extraHttpPorts`, `extraTlsPorts`, `extraTcpPorts`) and the dataplane `BOUND_PORTS` / `L4_PORTS` / `GATEWAY_ADDRESS` environment. There is one deployment model: the controller provisions a dataplane Deployment, Service and PodDisruptionBudget per Gateway, every dataplane names its Gateway (the config stream rejects one that does not), and every listener port is bound from the compiled config.
- The host-side conformance targets (`tests/conformance/Makefile`, `CONFORMANCE_SHARED_ADDRESS`, `make deploy-legacy`, `deploy-tls`) and the k3d host port mappings they needed. The suite runs in-cluster only (`make conformance-image && make conformance-run`).
- Dead plumbing: `CompiledConfig.tls` (certificates live on `Listener.tls_cert_ref`), `ConfigRequest.bound_ports`, the dataplane's `tls_cert_loaded` readiness flag, and the per-backend client-certificate map (a dataplane serves one Gateway, so it has one backend client certificate).

### Known gaps

- UDPRoute (GATEWAY-UDP profile) is not implemented and not claimed. `HTTPRouteMultipleGateways` passes in `PerGateway` mode; `Legacy` deployments report one address for every Gateway and skip it explicitly (`CONFORMANCE_SHARED_ADDRESS=true`).

### Fixed

- Route status no longer fights other implementations. Every route reconciler wrote `status.parents` as only its own entries; the list is atomic under server-side apply, so on a route whose parentRefs span two implementations each controller erased the other's entry and both reconciled forever (~190 reconciles/s on one HTTPRoute, seen with agentgateway on the same cluster). `status::merge_route_parents` keeps other controllers' entries, the diff-before-write compares only ours, and parentRefs to Gateways or ListenerSets this controller does not manage (or that do not exist) get no entry from Portus, as the spec requires.
- No implicit circuit breaker or connection limit. The dataplane gave every backend a 5-failure/30 s breaker and a 128-connection limit even without a CircuitBreakerPolicy or ConnectionPolicy, so a backend that answered 5xx a few times was replaced by a `503 circuit is open` from the Gateway itself (caught by the `HTTPRouteRetry` conformance test). Breakers and limiters now exist only where a policy attaches one.

- The dataplane no longer waits 5 s for a TLS certificate before starting Pingora when the first applied config carries none (HTTP-only and TLS-passthrough Gateways): the health port came up 5 s late, so every such per-Gateway pod was not-Ready for at least that long, and under load the readiness lag stretched to 30 s+ and starved conformance tests of their time budget.
- In `Shared`/`PerGateway` modes a Gateway's `status.addresses` is published only once its dataplane Service has a ready endpoint *and* the controller has opened a TCP connection to the ClusterIP itself (1.5 s probe, 1 s requeue while withheld; EndpointSlice watch re-reconciles the Gateway; addresses now count as a status change). A ready endpoint alone was not enough: kube-proxy programs the Service after the EndpointSlice turns ready, and a client dialing in that window still hung. Publishing the ClusterIP the instant the Service was created let a client that dials immediately send its first SYN before kube-proxy had programmed the Service, pinning a conntrack entry that is never DNAT'd, so the connect blackholed for its whole timeout. Seen as 30 s TCP/TLS connect hangs (`TCPRouteParentRefPortAndSectionName`, `TLSRouteMixedTerminationSameNamespace`) on freshly created Gateways in back-to-back conformance runs.
- BackendTLSPolicy status could never be written when the cluster had more than 16 Gateways and the policy was reconciled before the HTTPRoute that references its Service: the ancestor fallback listed every Gateway in the *store* (all namespaces), the API server rejected the patch (`status.ancestors: Too many: 27: must have at most 16 items`), the failure was only logged, and the next attempt was the 300 s requeue. The fallback is now the policy's own namespace, ancestors are sorted and capped at 16, a failed status write returns an error (30 s requeue), and the policy controller watches HTTPRoutes so the ancestor list updates when the route lands.

- The dataplane sizes its Pingora worker pool from its own CPU allocation (`DATAPLANE_THREADS`, set by the provisioner from the pod's CPU request, else the cgroup v2 quota) instead of the node's CPU count. Twelve per-Gateway dataplanes on a 10-CPU node previously asked for 120 worker threads between them.
- Per-Gateway dataplane pods use a 1 s readiness probe (was 2 s delay / 5 s period) and a 5 s termination grace period. The conformance suite gates every test on all pods in the Gateway's namespace being Ready, so a slow probe on one Gateway's pod stalled unrelated parallel tests; production rollouts are quicker for the same reason.
- L4 backend connects (TLS passthrough, TLSRoute terminate, TCPRoute) are bounded to 5 s. An endpoint that had just gone away left the client waiting on kernel SYN retries with nothing sent, which a TLS client sees as a handshake that never completes.
- In `Shared`/`PerGateway` modes a Gateway that is not Accepted reports no address (it has no dataplane) instead of the Legacy static address.
- TLS certificate rotation was silently ignored by the dataplane when the new PEM had the same length as the old one (the hot-reload compared lengths); it now compares a content hash. Found by the conformance suite recreating same-named Secrets between runs: the dataplane kept serving the previous run's certificate.
- TLS and TCP Gateway listeners bind their ports as soon as the listener is programmed, not only once a route attaches, so a TLSRoute/TCPRoute created a moment after its Gateway does not see connection refusals.
- Data planes are forgotten when their config stream ends, so pod churn (one Deployment per Gateway) can no longer exhaust the node cap and reject new pods' Programmed ACKs.
- Per-Gateway objects are named `portus-<gateway>-<uid prefix>`: a Gateway deleted and recreated under the same name no longer collides with the previous Service's Endpoints (`endpoints "..." already exists` left the new ClusterIP with no endpoints).
- A ConfigMap created or changed after the BackendTLSPolicy that references it now re-reconciles that policy immediately (ConfigMap watch mapped to referencing policies) instead of waiting for the 300 s requeue.
- HTTPS connections no longer lose the client address. The SNI mux used to proxy terminate-mode connections over a second TCP connection to Pingora on `127.0.0.1:18443`, so per-IP rate limiting, IP allowlists, `X-Forwarded-For` and access logs saw `127.0.0.1` for every TLS client. The mux now hands the accepted socket to Pingora's HTTPS service in-process (`ServerAddress::Handoff` / `add_tls_handoff` in the patched pingora-core); no loopback hop, no extra copy, and the router's internal-port remapping is gone.
- Every API-server write (status patches, Lease renew/acquire/release, the programmed-trigger annotation) runs under a 15 s deadline (`status::with_write_timeout`), and the kube client restores the 295 s read timeout that kube-client 4 dropped. Without either, one stalled HTTP/2 request wedged the owning reconciler forever: seen live when a Gateway status patch never returned and the Gateway stayed `Accepted=Unknown` for the rest of the run. A stalled Lease renewal would have silently lost leadership the same way.
- Request mirrors now carry the full request target (path and query); the mirror previously dropped the query string.
- `allowedRoutes.namespaces.from: Same` on a ListenerSet listener is evaluated against the ListenerSet's namespace (not its Gateway's) at compile time, matching the reconcilers.
- SNI extraction waits for the whole TLS ClientHello instead of trusting a single `peek()`. Large ClientHellos (post-quantum key shares) split across TCP segments were classified as "no SNI" and misrouted to the HTTPS handler instead of their TLS passthrough / terminate route.
- Health-check state and round-robin position no longer reset on every config apply.
- `rustls-webpki` 0.103.15 (RUSTSEC-2026-0098, -0099 name-constraint bypasses; -0104 CRL parse panic).
- Hostname intersection now allows multi-level subdomain wildcards per Gateway API spec (e.g., `*.bar.example.com` matching `foo.bar.example.com`).
- Case-insensitive hostname matching and single-level wildcard semantics aligned to spec.
- CORS preflight requests returning 403 when they should have been handled by the CORS filter.
- Vary header append logic (was overwriting instead of appending).
- Mirror request headers were missing host and content-length.
- Weighted backend counter was not resetting across recompilations.
- Health endpoint moved back to main Tokio runtime to avoid blocking the proxy event loop.
- Stale Secrets and GatewayClasses are now pruned from the ConfigStore.
- Selector namespace safety -- cross-namespace selectors no longer leak resources.
- `observedGeneration` now correctly tracks the most recent generation seen by the reconciler.
- Controller no longer reports ready before first config compilation completes.
- Conformance race condition caused by per-resource `get_opt` in the prune loop.

### Security

- Wave 1: Constant-time comparison for auth tokens, input injection guards on header values, panic safety for all request handlers.
- Wave 2: gRPC TLS enabled by default between controller and dataplane. Dataplane ServiceAccount isolated from controller permissions.
- Wave 4: Removed all `unwrap()` calls from production code paths. Added mutex poison recovery.
- Comprehensive security review covering timing attacks, input validation, resource exhaustion, and privilege boundaries.
- Dependency update to address known CVEs in transitive dependencies.

## [0.1.0] - 2026-03-21

Initial release with full Gateway API conformance.

### Added

- 425/425 Gateway API conformance tests passing (experimental channel, v1.5.1): HTTP 61/61, GRPC 13/13, TLS 22/22.
- Kubernetes controller watching Gateway, HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, ReferenceGrant, and Secret resources.
- Protobuf-based config pipeline: reconcilers populate a ConfigStore, `compile_config` produces a CompiledConfig proto, streamed to dataplanes over gRPC.
- Pingora-based dataplane with atomic config swap via ArcSwap -- no dropped connections during reconfiguration.
- Full Gateway API route matching: exact/prefix/regex paths, header matching, method matching, query parameter matching, hostname matching with wildcard intersection.
- HTTPRoute filters: RequestHeaderModifier, ResponseHeaderModifier, RequestRedirect, URLRewrite, RequestMirror (including multiple mirrors and percentage-based), ExtensionRef.
- Backend request header modification and backend protocol selection (H2C, WebSocket).
- Redirect status codes: 301, 302, 303, 307, 308.
- TLS Terminate mode with dynamic certificate hot-reload from Kubernetes Secrets.
- TLS Passthrough mode with SNI-based routing.
- TCP proxy routing (TCPRoute).
- Cross-namespace backend references via ReferenceGrant.
- Weighted backend traffic splitting.
- Request and backend timeouts.
- Prometheus metrics endpoint.
- Health and readiness probes.
- Helm chart for deployment with configurable controller and dataplane parameters.
- Gateway API conformance test suite (Go, runs against live k3d cluster).

[0.2.0]: https://github.com/Portus-Gateway/Portus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Portus-Gateway/Portus/releases/tag/v0.1.0
