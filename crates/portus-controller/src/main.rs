pub mod ai_types;
pub mod compiler;
pub mod dataplane_identity;
#[cfg(test)]
mod conformance_tests;
pub mod gateway_types;
mod health;
pub mod idp_types;
mod grpc_server;
mod triggers;
pub mod leader_election;
pub mod policy_types;
pub mod reconcilers;
pub mod status;
pub mod registry;
pub mod storage_migration;
pub mod store;
#[cfg(test)]
mod test_support;

use std::sync::Arc;

use k8s_openapi::api::core::v1::{ConfigMap, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::api::Api;
use kube::runtime::reflector::ObjectRef;
use kube::runtime::Controller;
use portus_types::proto::portus::config::v1::config_distribution_server::ConfigDistributionServer;

use crate::ai_types::{AIProvider, AIRoute, AIUsagePolicy};
use crate::gateway_types::{GRPCRoute, Gateway, GatewayClass, HTTPRoute, ListenerSet, ReferenceGrant, TCPRoute, TLSRoute, UDPRoute};
use crate::policy_types::{
    APIKeyAuthPolicy, BasicAuthPolicy, CircuitBreakerPolicy, ConnectionPolicy,
    ExtAuthPolicy, GatewayParameters, HealthCheckPolicy, IPAllowlistPolicy, JWTAuthPolicy, RequestBodySizeLimitPolicy,
    RequestFilter, TrafficPolicy,
};
use crate::gateway_types::BackendTLSPolicy;
use crate::reconcilers::backend_tls_policy::reconcile_backend_tls_policy;
use crate::reconcilers::ai_provider::reconcile_ai_provider;
use crate::reconcilers::ai_route::reconcile_ai_route;
use crate::reconcilers::ai_usage_policy::reconcile_ai_usage_policy;
use crate::reconcilers::api_key_auth_policy::reconcile_api_key_auth_policy;
use crate::reconcilers::basic_auth_policy::reconcile_basic_auth_policy;
use crate::reconcilers::jwt_auth_policy::reconcile_jwt_auth_policy;
use crate::reconcilers::request_filter::reconcile_request_filter;
use crate::reconcilers::ext_auth_policy::reconcile_ext_auth_policy;
use crate::reconcilers::circuit_breaker_policy::reconcile_circuit_breaker_policy;
use crate::reconcilers::connection_policy::reconcile_connection_policy;
use crate::reconcilers::endpointslice::reconcile_endpointslice;
use crate::reconcilers::gateway::reconcile_gateway;
use crate::reconcilers::gateway_class::reconcile_gateway_class;
use crate::reconcilers::grpc_route::reconcile_grpc_route;
use crate::reconcilers::health_check_policy::reconcile_health_check_policy;
use crate::reconcilers::http_route::reconcile_http_route;
use crate::reconcilers::listener_set::reconcile_listener_set;
use crate::reconcilers::namespace::reconcile_namespace;
use crate::reconcilers::ip_allowlist_policy::reconcile_ip_allowlist_policy;
use crate::reconcilers::traffic_policy::reconcile_traffic_policy;
use crate::reconcilers::reference_grant::reconcile_reference_grant;
use crate::reconcilers::request_body_size_limit_policy::reconcile_request_body_size_limit_policy;
use crate::reconcilers::service::reconcile_service;
use crate::reconcilers::l4_route::reconcile_l4_route;
use crate::reconcilers::tls_route::reconcile_tls_route;
use crate::reconcilers::ReconcileContext;
use crate::reconcilers::endpointslice::reconcile_endpointslice_inner;
use crate::reconcilers::referenced::{self, Watched};
use crate::registry::{cache_then, controller, spawn, spec_controller, watch_config};
use crate::store::{ConfigStore, Event, RouteKind};
use crate::triggers::{ai_providers_for, backend_tls_policies_for, gateways_for, listener_sets_for, on_events, policies_for, routes_for, traffic_policies_for, PolicyRefs, RouteRefs};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    portus_types::panic::abort_on_uncaught_panic();
    // Install rustls crypto provider before any TLS operations (required by tonic TLS feature)
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls crypto provider");
    portus_types::logging::init("error");

    // kube-client 4 defaults `read_timeout` to None. Restore the kube 3 safety net
    // so a dead connection cannot hang a request indefinitely; watches are bounded
    // by the 290 s server-side timeout and bookmarks, so a healthy stream never
    // trips it. Individual writes get a much tighter bound via
    // `status::with_write_timeout`.
    let mut kube_config = kube::Config::infer().await?;
    kube_config.read_timeout = Some(std::time::Duration::from_secs(295));
    let client = kube::Client::try_from(kube_config)?;

    if std::env::args().nth(1).as_deref() == Some("migrate-storage") {
        // The chart passes the plurals of its multi-version CRDs, the same list its RBAC grants.
        let plurals: Vec<String> = std::env::args().skip(2).collect();
        if plurals.is_empty() {
            log::error!("migrate-storage needs the plurals of the CRDs to migrate, e.g. `migrate-storage airoutes agents`");
            std::process::exit(2);
        }
        if let Err(e) = storage_migration::run(client, &plurals).await {
            log::error!("{e}");
            std::process::exit(1);
        }
        return Ok(());
    }

    // Configuration errors stop the controller here, before it takes the
    // lease: the dataplane template, and the gRPC mTLS material (re-read
    // while running, so renewals and CA rotations need no restart).
    // `migrate-storage` above runs as a Helm hook with none of it set.
    reconcilers::gateway::init_dataplane_template()?;
    let grpc_tls = portus_types::mtls::TlsMaterial::load(portus_types::mtls::TlsFiles::from_env()?)?;
    let handshakes_per_address = portus_types::mtls::handshakes_per_address()?;

    let store = Arc::new(ConfigStore::new());
    let health = Arc::new(health::Health::default());
    // Probes answer from now on; /readyz stays 503 until the stale label below is gone.
    tokio::spawn(health::serve(Arc::clone(&health), Arc::clone(&store), Arc::clone(&grpc_tls)));

    // The controller Service selects the leader's pod by label. A restarted
    // container keeps its pod's labels, so drop ours before anything else.
    // Retried without limit: the pod stays unready meanwhile, so waiting out
    // an API outage is safe where exiting would only crash-loop.
    let pod_name = std::env::var("POD_NAME")
        .map_err(|_| "POD_NAME is not set: the controller labels its own pod (set it from the downward API, metadata.name)")?;
    let pod_namespace = std::env::var("PORTUS_NAMESPACE")
        .map_err(|_| "PORTUS_NAMESPACE is not set: the controller labels its own pod (set it from the downward API, metadata.namespace)")?;
    while let Err(e) = leader_election::label_own_pod(client.clone(), &pod_namespace, &pod_name, false).await {
        log::error!("could not remove the leader label from pod {pod_namespace}/{pod_name}: {e}; staying unready and retrying in 10 s");
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
    health.set_label_cleared();

    // --- Leader election: block until this instance holds the lease ---
    let leader_config = leader_election::LeaderElectionConfig::from_env()?;
    leader_election::acquire_lease(client.clone(), &leader_config).await?;
    // Renew from the moment the Lease is ours, so labelling below (which can
    // take a while) never lets it lapse to a standby.
    let leader_lost_rx = leader_election::spawn_renewal_task(client.clone(), &leader_config);
    health.set_leader();
    tokio::select! {
        labelled = leader_election::label_own_pod(client.clone(), &pod_namespace, &pod_name, true) => {
            if let Err(e) = labelled {
                log::error!("could not label pod {pod_namespace}/{pod_name} as leader, so no data plane can reach it: {e}; releasing the lease");
                leader_election::release_lease(client.clone(), &leader_config).await;
                return Err(e.into());
            }
        }
        _ = leader_election::lost(leader_lost_rx.clone()) => return Err("lost the lease while labelling this pod as leader".into()),
    }


    // A kind whose CRD is not installed counts as listed and empty (logged
    // once by `registry::spawn`) instead of being waited for.
    match registry::discover(&client).await {
        Ok(served) => registry::set_served(served),
        Err(e) => log::error!("API discovery failed ({e}); waiting for every watched kind to list, installed or not"),
    }

    let ctx = Arc::new(ReconcileContext {
        store: Arc::clone(&store),
        client: client.clone(),
    });

    // Run compilation loop on a dedicated thread with its own tokio runtime.
    // This guarantees it can never be starved by reconciler tasks flooding
    // the main runtime's worker threads during heavy resource churn.
    let comp_store = Arc::clone(&store);
    let comp_health = Arc::clone(&health);
    // Opened once every auth policy Kubernetes has is in the store (spawned
    // below, after the controllers). A dropped sender keeps it shut.
    let (auth_synced_tx, auth_synced_rx) = tokio::sync::oneshot::channel::<()>();
    let first_compile = async move {
        if auth_synced_rx.await.is_err() {
            log::error!("auth policy sync never finished; no config will be sent to data planes");
            std::future::pending::<()>().await;
        }
    };
    std::thread::Builder::new()
        .name("compilation-loop".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build compilation runtime");
            rt.block_on(async move {
                compiler::compilation_loop(comp_store, comp_health, first_compile).await;
                log::error!("BUG: compilation_loop exited — no more configs will be sent to data planes");
            });
        })
        .expect("failed to spawn compilation thread");

    // ── Controllers ─────────────────────────────────────────────────────────
    // Every kind goes through `registry::spawn`: shared error policy (404 →
    // evict, else requeue), ObjectNotFound eviction, per-kind timing. A kind
    // re-reconciles on its own watch and on the store's dependency events
    // (`triggers`): the reconciler owning some state publishes an event right
    // after writing it, and the controllers deriving status from that state
    // map the event to their objects. Kubernetes watches remain only where
    // the dependency is a Kubernetes object we do not otherwise reconcile in
    // order: the dataplane's EndpointSlice (`cache_then`), and the Secrets and
    // ConfigMaps of `reconcilers::referenced`, whose streams yield an object
    // after its data is cached. Either way the dependent reads the new data.
    // GatewayClass: re-run when the GatewayParameters its parametersRef names changes.
    let gc_ctrl = spec_controller::<GatewayClass>(&client);
    let gc_event_reader = gc_ctrl.store();
    let gc_ctrl = gc_ctrl.reconcile_on(on_events(&ctx.store, gc_event_reader, |event, reader| match event {
        Event::GatewayParameters(key) => reader
            .state()
            .iter()
            .filter(|gc| reconcilers::gateway_parameters::class_uses(gc, key))
            .map(|gc| ObjectRef::from_obj(gc.as_ref()))
            .collect(),
        _ => Vec::new(),
    }));
    let gc_reader = spawn(
        "GatewayClass",
        gc_ctrl,
        reconcile_gateway_class,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, _ns: Option<&str>, name: &str| reconcilers::gateway_class::forget(store, name))),
    );

    // Gateway: owns its provisioned Service/Deployment; re-run on the
    // ConfigMaps its spec.tls names and on the EndpointSlice of its dataplane
    // Service (address publication); everything else (class, routes,
    // ListenerSets, Programmed acks, ReferenceGrants, Namespace labels,
    // Secrets) arrives as store events.
    let gw_ctrl = spec_controller::<Gateway>(&client)
        .owns(Api::<Service>::all(client.clone()), watch_config())
        .owns(Api::<k8s_openapi::api::apps::v1::Deployment>::all(client.clone()), watch_config());
    let gw_reader_for_cm = gw_ctrl.store();
    let gw_reader_for_events = gw_ctrl.store();
    let gw_reader_for_eps = gw_ctrl.store();
    let gw_event_store = ctx.store.clone();
    let btls_ctrl = spec_controller::<BackendTLSPolicy>(&client);

    // Secrets and ConfigMaps: names watched, data cached only for what is
    // referenced (`reconcilers::referenced`). The references come from the
    // specs (reflectors), so an object named by a spec whose reconcile has not
    // stored it yet, or that failed to resolve, still has its data fetched.
    let gw_specs = gw_ctrl.store();
    let secret_refs: referenced::References = Arc::new(move |store: &ConfigStore| {
        let mut refs = store.referenced_secrets();
        refs.extend(referenced::owned_gateway_refs(store, &gw_specs.state()).0);
        // Followed so that rotating it publishes `Event::Secret`, which
        // re-provisions every Gateway's data plane certificate.
        let tpl = reconcilers::gateway::dataplane_template();
        refs.insert(crate::store::NamespacedName { namespace: tpl.controller_namespace.clone(), name: tpl.grpc_tls_secret.clone() });
        refs
    });
    // Gateways and auth policies follow Secrets through `Event::Secret`.
    let (secrets, []) = referenced::watch::<Secret, 0>(&client, ctx.store.clone(), secret_refs);
    let gw_specs = gw_ctrl.store();
    let btls_specs = btls_ctrl.store();
    let config_map_refs: referenced::References = Arc::new(move |store: &ConfigStore| {
        let mut refs = referenced::owned_gateway_refs(store, &gw_specs.state()).1;
        refs.extend(referenced::backend_tls_ca_refs(store, &btls_specs.state()));
        refs
    });
    let (config_maps, [gw_config_map_changes, btls_config_map_changes]) = referenced::watch::<ConfigMap, 2>(&client, ctx.store.clone(), config_map_refs);
    let secrets = Arc::new(secrets);
    let config_maps = Arc::new(config_maps);
    {
        let (secrets, config_maps, store) = (Arc::clone(&secrets), Arc::clone(&config_maps), Arc::clone(&store));
        health.set_cache_metrics(Box::new(move || secrets.render_metrics(&store) + &config_maps.render_metrics(&store)));
    }

    let gw_ctrl = gw_ctrl
        .watches_stream(gw_config_map_changes, move |cm| {
            let (Some(ns), Some(name)) = (cm.metadata.namespace.as_deref(), cm.metadata.name.as_deref()) else {
                return Vec::new();
            };
            gw_reader_for_cm
                .state()
                .iter()
                .filter(|gw| gateway_references_ca_config_map(gw, ns, name))
                .map(|gw| ObjectRef::from_obj(gw.as_ref()))
                .collect::<Vec<_>>()
        })
        .watches(Api::<EndpointSlice>::all(client.clone()), watch_config(), cache_then(ctx.store.clone(), reconcile_endpointslice_inner, move |eps| {
            let Some(labels) = eps.metadata.labels.as_ref() else { return Vec::new() };
            let gateways = gw_reader_for_eps.state();
            let names = gateways.iter().filter_map(|gw| Some((gw.metadata.namespace.as_deref()?, gw.metadata.name.as_deref()?)));
            reconcilers::provisioner::gateway_for_labels(labels, names)
                .map(|(ns, name)| ObjectRef::new(&name).within(&ns))
                .into_iter()
                .collect::<Vec<_>>()
        }))
        .reconcile_on(on_events(&ctx.store, gw_reader_for_events, move |event, reader| {
            gateways_for(event, &reader.state(), &gw_event_store)
        }));
    let gw_reader = spawn(
        "Gateway",
        gw_ctrl,
        reconcile_gateway,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| {
            let key = crate::store::NamespacedName { namespace: ns.unwrap_or_default().to_string(), name: name.to_string() };
            store.gw.gateway_tls.remove(&key);
            let removed = store.remove_and_notify(&store.gw.gateways, &key).is_some();
            if removed {
                store.publish(Event::Gateway(key));
            }
            removed
        })),
    );

    let ls_ctrl = spec_controller::<ListenerSet>(&client);
    let ls_event_reader = ls_ctrl.store();
    let ls_ctrl = ls_ctrl.reconcile_on(on_events(&ctx.store, ls_event_reader, |event, reader| listener_sets_for(event, &reader.state())));
    let ls_reader = spawn(
        "ListenerSet",
        ls_ctrl,
        reconcile_listener_set,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| {
            let key = crate::store::NamespacedName { namespace: ns.unwrap_or_default().to_string(), name: name.to_string() };
            match store.remove_and_notify(&store.gw.listener_sets, &key) {
                Some((_, gone)) => {
                    store.publish(Event::ListenerSet { key, parent: gone.parent_gateway });
                    true
                }
                None => false,
            }
        })),
    );

    let hr_reader = spawn("HTTPRoute", route_controller::<HTTPRoute>(&client, &ctx.store), reconcile_http_route, ctx.clone(), Some(gone_route(|s| &s.routes.http_routes, RouteKind::Http)));
    // AI gateway: providers (with a resolver keeping their endpoints fresh) and routes.
    // Data plane acks and a minted credential that was fetched, failed or
    // expired rewrite provider status.
    let aip_ctrl = spec_controller::<AIProvider>(&client);
    let aip_event_reader = aip_ctrl.store();
    let aip_ctrl = aip_ctrl.reconcile_on(on_events(&ctx.store, aip_event_reader, |event, reader| ai_providers_for(event, &reader.state())));
    let aip_reader = spawn(
        "AIProvider",
        aip_ctrl,
        reconcile_ai_provider,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::ai_provider::forget(store, ns.unwrap_or_default(), name))),
    );
    let air_reader = spawn("AIRoute", route_controller::<AIRoute>(&client, &ctx.store), reconcile_ai_route, ctx.clone(), Some(gone_route(|s| &s.ai.ai_routes, RouteKind::Ai)));
    tokio::spawn(reconcilers::ai_provider::resolve_loop(ctx.store.clone()));
    tokio::spawn(reconcilers::ai_credential::refresh_loop(ctx.store.clone()));
    let aiup_reader = spawn("AIUsagePolicy", policy_controller::<AIUsagePolicy>(&client, &ctx.store), reconcile_ai_usage_policy, ctx.clone(), Some(gone_policy("AIUsagePolicy", |s| &s.ai.ai_usage_policies)));
    let grpc_reader = spawn("GRPCRoute", route_controller::<GRPCRoute>(&client, &ctx.store), reconcile_grpc_route, ctx.clone(), Some(gone_route(|s| &s.routes.grpc_routes, RouteKind::Grpc)));
    let tls_reader = spawn("TLSRoute", route_controller::<TLSRoute>(&client, &ctx.store), reconcile_tls_route, ctx.clone(), Some(gone_route(|s| &s.routes.tls_routes, RouteKind::Tls)));
    let tcp_reader = spawn("TCPRoute", route_controller::<TCPRoute>(&client, &ctx.store), reconcile_l4_route::<TCPRoute>, ctx.clone(), Some(gone_route(|s| &s.routes.tcp_routes, RouteKind::Tcp)));
    let udp_reader = spawn("UDPRoute", route_controller::<UDPRoute>(&client, &ctx.store), reconcile_l4_route::<UDPRoute>, ctx.clone(), Some(gone_route(|s| &s.routes.udp_routes, RouteKind::Udp)));

    // Caches the routes, Gateways and ListenerSets read from: each publishes
    // its own event on change.
    let ns_reader = spawn(
        "Namespace",
        controller::<k8s_openapi::api::core::v1::Namespace>(&client),
        reconcile_namespace,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, _ns: Option<&str>, name: &str| reconcilers::namespace::forget(store, name))),
    );
    let rg_reader = spawn(
        "ReferenceGrant",
        spec_controller::<ReferenceGrant>(&client),
        reconcile_reference_grant,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| {
            let namespace = ns.unwrap_or_default().to_string();
            let key = crate::store::NamespacedName { namespace: namespace.clone(), name: name.to_string() };
            let removed = store.remove_and_notify(&store.reference_grants, &key).is_some();
            if removed {
                store.publish(Event::ReferenceGrant { namespace });
            }
            removed
        })),
    );
    // The Gateway controller's EndpointSlice watch (above) also caches every
    // slice it sees, a deleted one included, which can put it back after this
    // hook dropped it; the periodic prune (below) removes it again.
    let eps_reader = spawn(
        "EndpointSlice",
        controller::<EndpointSlice>(&client),
        reconcile_endpointslice,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::endpointslice::forget(store, ns.unwrap_or_default(), name))),
    );
    let svc_reader = spawn(
        "Service",
        controller::<Service>(&client),
        reconcile_service,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::service::forget(store, ns.unwrap_or_default(), name))),
    );

    // Policies: re-run on data plane acks (Programmed) and when a sibling on
    // the same target changes (conflict resolution).
    // TrafficPolicy: several targets, so it follows its own events
    // (`triggers::traffic_policies_for`) and wakes the siblings on each target.
    let traffic_ctrl = spec_controller::<TrafficPolicy>(&client);
    let traffic_events = traffic_ctrl.store();
    let traffic_ctrl =
        traffic_ctrl.reconcile_on(on_events(&ctx.store, traffic_events, |event, reader| traffic_policies_for(event, &reader.state())));
    let traffic_reader = spawn(
        "TrafficPolicy",
        traffic_ctrl,
        reconcile_traffic_policy,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::traffic_policy::forget(store, ns.unwrap_or_default(), name))),
    );
    let cbp_reader = spawn("CircuitBreakerPolicy", policy_controller::<CircuitBreakerPolicy>(&client, &ctx.store), reconcile_circuit_breaker_policy, ctx.clone(), Some(gone_policy("CircuitBreakerPolicy", |s| &s.policies.circuit_breaker_policies)));
    let cp_reader = spawn("ConnectionPolicy", policy_controller::<ConnectionPolicy>(&client, &ctx.store), reconcile_connection_policy, ctx.clone(), Some(gone_policy("ConnectionPolicy", |s| &s.policies.connection_policies)));
    let bap_reader = spawn("BasicAuthPolicy", policy_controller::<BasicAuthPolicy>(&client, &ctx.store), reconcile_basic_auth_policy, ctx.clone(), Some(gone_policy("BasicAuthPolicy", |s| &s.policies.basic_auth_policies)));
    let akp_reader = spawn("APIKeyAuthPolicy", policy_controller::<APIKeyAuthPolicy>(&client, &ctx.store), reconcile_api_key_auth_policy, ctx.clone(), Some(gone_policy("APIKeyAuthPolicy", |s| &s.policies.api_key_auth_policies)));
    let jwt_reader = spawn("JWTAuthPolicy", policy_controller::<JWTAuthPolicy>(&client, &ctx.store), reconcile_jwt_auth_policy, ctx.clone(), Some(gone_policy("JWTAuthPolicy", |s| &s.policies.jwt_auth_policies)));
    let eap_reader = spawn("ExtAuthPolicy", policy_controller::<ExtAuthPolicy>(&client, &ctx.store), reconcile_ext_auth_policy, ctx.clone(), Some(gone_policy("ExtAuthPolicy", |s| &s.policies.ext_auth_policies)));
    let iap_reader = spawn("IPAllowlistPolicy", policy_controller::<IPAllowlistPolicy>(&client, &ctx.store), reconcile_ip_allowlist_policy, ctx.clone(), Some(gone_policy("IPAllowlistPolicy", |s| &s.policies.ip_allowlist_policies)));
    let bsl_reader = spawn("RequestBodySizeLimitPolicy", policy_controller::<RequestBodySizeLimitPolicy>(&client, &ctx.store), reconcile_request_body_size_limit_policy, ctx.clone(), Some(gone_policy("RequestBodySizeLimitPolicy", |s| &s.policies.request_body_size_limit_policies)));
    let hcp_reader = spawn("HealthCheckPolicy", policy_controller::<HealthCheckPolicy>(&client, &ctx.store), reconcile_health_check_policy, ctx.clone(), Some(gone_policy("HealthCheckPolicy", |s| &s.policies.health_check_policies)));
    // RequestFilters (listener filters' extensionRef targets): their Gateways
    // re-run through Event::RequestFilter.
    let rf_reader = spawn(
        "RequestFilter",
        controller::<RequestFilter>(&client),
        reconcile_request_filter,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::request_filter::forget(store, ns.unwrap_or_default(), name))),
    );
    // GatewayParameters: their Gateways re-run through Event::GatewayParameters.
    let gp_reader = spawn(
        "GatewayParameters",
        controller::<GatewayParameters>(&client),
        reconcilers::gateway_parameters::reconcile_gateway_parameters,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::gateway_parameters::forget(store, ns.unwrap_or_default(), name))),
    );
    tokio::spawn(reconcilers::gateway_parameters::mark_synced(
        ctx.store.clone(),
        gp_reader.clone(),
        reconcilers::gateway_parameters::SYNC_DEADLINE,
    ));
    // Portus as an OpenID provider: IdentityProviders (keys, issuer route)
    // and the OIDCClients registered with them; OIDCClients re-run when
    // their IdentityProvider changes. bundle_loop hands portus-idp the result.
    // An IdentityProvider's delete or issuer change re-runs those waiting for its issuer.
    let idp_ctrl = controller::<crate::idp_types::IdentityProvider>(&client);
    let idp_event_reader = idp_ctrl.store();
    let idp_store = ctx.store.clone();
    let idp_ctrl = idp_ctrl.reconcile_on(on_events(&ctx.store, idp_event_reader, move |event, reader| match event {
        Event::IdentityProvider(_) => {
            let all = reader.state();
            reconcilers::identity_provider::waiting_for_an_issuer(&idp_store, all.iter().map(AsRef::as_ref)).into_iter().map(ObjectRef::from_obj).collect()
        }
        _ => Vec::new(),
    }));
    let idp_reader = spawn(
        "IdentityProvider",
        idp_ctrl,
        reconcilers::identity_provider::reconcile_identity_provider,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::identity_provider::forget(store, ns.unwrap_or_default(), name))),
    );
    let oc_ctrl = controller::<crate::idp_types::OIDCClient>(&client);
    let oc_event_reader = oc_ctrl.store();
    let oc_ctrl = oc_ctrl.reconcile_on(on_events(&ctx.store, oc_event_reader, |event, reader| match event {
        Event::IdentityProvider(idp) => reader
            .state()
            .iter()
            .filter(|c| {
                let ns = c.metadata.namespace.as_deref().unwrap_or_default();
                c.spec.identity_provider_ref.name == idp.name && c.spec.identity_provider_ref.namespace.as_deref().unwrap_or(ns) == idp.namespace
            })
            .map(|c| ObjectRef::from_obj(c.as_ref()))
            .collect(),
        Event::Namespace(ns) => reader.state().iter().filter(|c| c.metadata.namespace.as_deref() == Some(ns.as_str())).map(|c| ObjectRef::from_obj(c.as_ref())).collect(),
        _ => Vec::new(),
    }));
    let oc_reader = spawn(
        "OIDCClient",
        oc_ctrl,
        reconcilers::oidc_client::reconcile_oidc_client,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::oidc_client::forget(store, ns.unwrap_or_default(), name))),
    );
    // Agents: re-run when their IdentityProvider or namespace labels change
    // (allowedAgents / allowedDelegation selectors).
    let ag_ctrl = controller::<crate::idp_types::Agent>(&client);
    let ag_event_reader = ag_ctrl.store();
    let ag_ctrl = ag_ctrl.reconcile_on(on_events(&ctx.store, ag_event_reader, |event, reader| match event {
        Event::IdentityProvider(idp) => reader
            .state()
            .iter()
            .filter(|a| {
                let ns = a.metadata.namespace.as_deref().unwrap_or_default();
                a.spec.identity_provider_ref.name == idp.name && a.spec.identity_provider_ref.namespace.as_deref().unwrap_or(ns) == idp.namespace
            })
            .map(|a| ObjectRef::from_obj(a.as_ref()))
            .collect(),
        Event::Namespace(ns) => reader.state().iter().filter(|a| a.metadata.namespace.as_deref() == Some(ns.as_str())).map(|a| ObjectRef::from_obj(a.as_ref())).collect(),
        _ => Vec::new(),
    }));
    let ag_reader = spawn(
        "Agent",
        ag_ctrl,
        reconcilers::agent::reconcile_agent,
        ctx.clone(),
        Some(Arc::new(|store: &ConfigStore, ns: Option<&str>, name: &str| reconcilers::agent::forget(store, ns.unwrap_or_default(), name))),
    );
    tokio::spawn(reconcilers::identity_provider::bundle_loop(ctx.store.clone(), client.clone()));

    // BackendTLSPolicy: re-run when the ConfigMap holding its CA changes, and
    // (as store events) on acks, siblings, and routes using its target Service
    // (ancestors).
    let btls_cm_reader = btls_ctrl.store();
    let btls_event_reader = btls_ctrl.store();
    let btls_ctrl = btls_ctrl
        .watches_stream(btls_config_map_changes, move |cm| {
            let (Some(ns), Some(name)) = (cm.metadata.namespace.as_deref(), cm.metadata.name.as_deref()) else {
                return Vec::new();
            };
            btls_cm_reader
                .state()
                .iter()
                .filter(|p| backend_tls_policy_references_ca_config_map(p, ns, name))
                .map(|p| ObjectRef::from_obj(p.as_ref()))
                .collect::<Vec<_>>()
        })
        .reconcile_on(on_events(&ctx.store, btls_event_reader, |event, reader| backend_tls_policies_for(event, &reader.state())));
    let btls_reader = spawn("BackendTLSPolicy", btls_ctrl, reconcile_backend_tls_policy, ctx.clone(), Some(gone_policy("BackendTLSPolicy", |s| &s.policies.backend_tls_policies)));


    {
        let (store, basic, api_key, jwt, ext) = (Arc::clone(&store), bap_reader.clone(), akp_reader.clone(), jwt_reader.clone(), eap_reader.clone());
        tokio::spawn(async move {
            match auth_policies_synced(&store, &basic, &api_key, &jwt, &ext).await {
                Ok(()) => {
                    log::info!("auth policies synced; compiling");
                    let _ = auth_synced_tx.send(());
                }
                Err(e) => log::error!("auth policy reflector closed before ready ({e}); config stays unsent"),
            }
        });
    }

    // Once every watched kind has listed, the compile loop may start
    // (`Health::mark_synced`). Then periodic store pruning: kube-rs doesn't
    // always emit ObjectNotFound for deleted objects (e.g. deleted with no
    // requeue pending), so every two minutes each ConfigStore map is checked
    // against the controllers' own reflector caches (no LISTs against the API
    // server).
    {
        let prune_store = Arc::clone(&store);
        let readers = PruneReaders {
            http_routes: hr_reader,
            gateways: gw_reader,
            listener_sets: ls_reader,
            reference_grants: rg_reader,
            grpc_routes: grpc_reader,
            tls_routes: tls_reader,
            tcp_routes: tcp_reader,
            udp_routes: udp_reader,
            traffic_policies: traffic_reader,
            circuit_breaker_policies: cbp_reader,
            connection_policies: cp_reader,
            basic_auth_policies: bap_reader,
            api_key_auth_policies: akp_reader,
            jwt_auth_policies: jwt_reader,
            ext_auth_policies: eap_reader,
            request_filters: rf_reader,
            gateway_parameters: gp_reader,
            identity_providers: idp_reader,
            oidc_clients: oc_reader,
            agents: ag_reader,
            ip_allowlist_policies: iap_reader,
            request_body_size_limit_policies: bsl_reader,
            health_check_policies: hcp_reader,
            backend_tls_policies: btls_reader,
            ai_providers: aip_reader,
            ai_routes: air_reader,
            ai_usage_policies: aiup_reader,
            secrets: Arc::clone(&secrets),
            config_maps: Arc::clone(&config_maps),
            gateway_classes: gc_reader,
            endpoint_slices: eps_reader,
        };
        let sync_health = Arc::clone(&health);
        tokio::spawn(async move {
            // Never compile or prune against a cache that has not finished its
            // initial list: an empty store would look like "everything was
            // deleted".
            let mut waits = readers.list_waits();
            waits.push(("Namespace", Box::pin(ns_reader.wait_until_ready())));
            waits.push(("Service", Box::pin(svc_reader.wait_until_ready())));
            let listed = health::wait_listed(waits, std::time::Duration::from_secs(30), |pending| {
                log::warn!("still waiting for these kinds to list before compiling: {}; check that their CRDs are installed (the Gateway API experimental bundle and the chart's CRDs) and that the controller can list them", pending.join(", "));
            });
            if let Err(e) = listed.await {
                log::error!("a reflector store closed before its initial list ({e}); not compiling, readiness stays false");
                return;
            }
            log::info!("every watched kind has listed; compiling");
            sync_health.mark_synced(&prune_store);
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(120)).await;
                let pruned = readers.prune(&prune_store);
                if pruned > 0 {
                    log::info!("prune: removed {pruned} stale entries from store");
                    prune_store.notify_change();
                }
            }
        });
    }

    grpc_tls.spawn_reloader(|_| {});
    let template = reconcilers::gateway::dataplane_template();
    tokio::spawn(dataplane_identity::renew_loop(
        client.clone(),
        Arc::clone(&store),
        template.controller_namespace.clone(),
        template.grpc_tls_secret.clone(),
        template.cert_validity,
    ));

    // Start gRPC server on a dedicated tokio runtime so reconciler bursts
    // cannot starve h2 keepalive processing (which caused KeepAliveTimedOut
    // errors and broken-pipe disconnects under heavy resource churn).
    let grpc_addr = grpc_listen_addr(std::env::var("PORTUS_GRPC_PORT").ok().as_deref())?;
    let grpc_store = Arc::clone(&store);
    // The gRPC thread runs for the life of the process; nothing joins it.
    let _grpc_handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("grpc-server")
            .enable_all()
            .build()
            .expect("failed to build gRPC runtime");
        rt.block_on(async move {
            let server = grpc_server::ConfigServer {
                store: grpc_store,
                grants: Arc::clone(&grpc_tls),
            };
            let router = tonic::transport::Server::builder()
                .max_concurrent_streams(portus_types::mtls::MAX_STREAMS_PER_CONNECTION)
                .http2_keepalive_interval(Some(std::time::Duration::from_secs(15)))
                .http2_keepalive_timeout(Some(std::time::Duration::from_secs(60)))
                .http2_adaptive_window(Some(true))
                .add_service(
                    ConfigDistributionServer::new(server)
                        .max_encoding_message_size(64 * 1024 * 1024) // 64MB — compiled config can include TLS certs
                );
            let served = match tokio::net::TcpListener::bind(grpc_addr).await {
                Ok(listener) => {
                    log::info!("controller gRPC server listening on {grpc_addr} (mTLS, client certificates required)");
                    router.serve_with_incoming(portus_types::mtls::incoming(listener, grpc_tls.server_config(), handshakes_per_address)).await
                }
                Err(e) => {
                    log::error!("failed to bind gRPC server on {grpc_addr}: {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = served {
                log::error!("gRPC server failed: {e}");
                std::process::exit(1);
            }
        });
    });

    // Wait for shutdown signal OR leadership loss.
    // grpc_handle.join() is a blocking call that would steal a tokio worker thread,
    // starving the compilation loop and reconcilers under heavy load.
    // Kubernetes stops pods with SIGTERM; SIGINT covers local runs.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut still_leader = true;
    let mut restart_for: Option<Vec<String>> = None;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            log::info!("received SIGINT, exiting");
        }
        _ = sigterm.recv() => {
            log::info!("received SIGTERM, exiting");
        }
        _ = leader_election::lost(leader_lost_rx) => {
            still_leader = false;
            log::error!("leadership lost, shutting down to allow new leader to take over");
        }
        // Simpler than starting watchers late: a restart rediscovers, and the
        // standby takes the released Lease meanwhile.
        kinds = registry::crds_installed_since_start(client.clone()) => {
            log::error!("CRDs installed since start: {}; restarting to watch them", kinds.join(", "));
            restart_for = Some(kinds);
        }
    }
    if !still_leader {
        // Drop the label so the Service stops sending data planes here at
        // once rather than when the pod goes; bounded, the exit matters more.
        match tokio::time::timeout(std::time::Duration::from_secs(2), leader_election::label_own_pod(client.clone(), &pod_namespace, &pod_name, false)).await {
            Ok(Ok(())) => log::info!("removed the leader label from pod {pod_namespace}/{pod_name}"),
            Ok(Err(e)) => log::warn!("could not remove the leader label from pod {pod_namespace}/{pod_name}: {e}"),
            Err(_) => log::warn!("removing the leader label from pod {pod_namespace}/{pod_name} took over 2 s; exiting anyway"),
        }
        return Err("leadership lost".into());
    }
    // The label goes before the Lease, so two pods never carry it at once.
    if restart_for.is_some()
        && let Err(e) = leader_election::label_own_pod(client.clone(), &pod_namespace, &pod_name, false).await
    {
        log::warn!("could not remove the leader label from pod {pod_namespace}/{pod_name}: {e}");
    }
    // Hand the lease over now rather than making the successor wait for expiry.
    leader_election::release_lease(client.clone(), &leader_config).await;
    if let Some(kinds) = restart_for {
        return Err(format!("restarting to watch CRDs installed since start: {}", kinds.join(", ")).into());
    }
    Ok(())
}

/// Reflector stores for every kind the prune task reconciles against.
struct PruneReaders {
    http_routes: kube::runtime::reflector::Store<HTTPRoute>,
    gateways: kube::runtime::reflector::Store<Gateway>,
    listener_sets: kube::runtime::reflector::Store<ListenerSet>,
    reference_grants: kube::runtime::reflector::Store<ReferenceGrant>,
    grpc_routes: kube::runtime::reflector::Store<GRPCRoute>,
    tls_routes: kube::runtime::reflector::Store<TLSRoute>,
    tcp_routes: kube::runtime::reflector::Store<TCPRoute>,
    udp_routes: kube::runtime::reflector::Store<UDPRoute>,
    traffic_policies: kube::runtime::reflector::Store<TrafficPolicy>,
    circuit_breaker_policies: kube::runtime::reflector::Store<CircuitBreakerPolicy>,
    connection_policies: kube::runtime::reflector::Store<ConnectionPolicy>,
    basic_auth_policies: kube::runtime::reflector::Store<BasicAuthPolicy>,
    api_key_auth_policies: kube::runtime::reflector::Store<APIKeyAuthPolicy>,
    jwt_auth_policies: kube::runtime::reflector::Store<JWTAuthPolicy>,
    ext_auth_policies: kube::runtime::reflector::Store<ExtAuthPolicy>,
    request_filters: kube::runtime::reflector::Store<RequestFilter>,
    gateway_parameters: kube::runtime::reflector::Store<GatewayParameters>,
    identity_providers: kube::runtime::reflector::Store<crate::idp_types::IdentityProvider>,
    oidc_clients: kube::runtime::reflector::Store<crate::idp_types::OIDCClient>,
    agents: kube::runtime::reflector::Store<crate::idp_types::Agent>,
    ip_allowlist_policies: kube::runtime::reflector::Store<IPAllowlistPolicy>,
    request_body_size_limit_policies: kube::runtime::reflector::Store<RequestBodySizeLimitPolicy>,
    health_check_policies: kube::runtime::reflector::Store<HealthCheckPolicy>,
    backend_tls_policies: kube::runtime::reflector::Store<BackendTLSPolicy>,
    ai_providers: kube::runtime::reflector::Store<AIProvider>,
    ai_routes: kube::runtime::reflector::Store<AIRoute>,
    ai_usage_policies: kube::runtime::reflector::Store<AIUsagePolicy>,
    secrets: Arc<Watched<Secret>>,
    config_maps: Arc<Watched<ConfigMap>>,
    gateway_classes: kube::runtime::reflector::Store<GatewayClass>,
    endpoint_slices: kube::runtime::reflector::Store<EndpointSlice>,
}

/// The config stream's listen address: `[::]:<PORTUS_GRPC_PORT>`, default 50051.
fn grpc_listen_addr(port: Option<&str>) -> Result<std::net::SocketAddr, String> {
    let port = match port {
        None => 50051,
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("PORTUS_GRPC_PORT={p:?} is not a port (1-65535); set controller.grpcPort"))?,
    };
    Ok(std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)))
}

/// Live (namespace, name) pairs from a reflector store.
fn live_names<K>(reader: &kube::runtime::reflector::Store<K>) -> std::collections::HashSet<(String, String)>
where
    K: kube::Resource<DynamicType = ()> + Clone + 'static,
{
    use kube::ResourceExt;
    reader
        .state()
        .iter()
        .map(|r| (r.namespace().unwrap_or_default(), r.name_any()))
        .collect()
}

/// Resolves once the four auth-policy reflectors have listed and every policy
/// they hold has a ConfigStore entry. Waits as long as that takes: compiling
/// earlier could serve a protected route without its policy.
async fn auth_policies_synced(
    store: &ConfigStore,
    basic: &kube::runtime::reflector::Store<BasicAuthPolicy>,
    api_key: &kube::runtime::reflector::Store<APIKeyAuthPolicy>,
    jwt: &kube::runtime::reflector::Store<JWTAuthPolicy>,
    ext: &kube::runtime::reflector::Store<ExtAuthPolicy>,
) -> Result<(), kube::runtime::reflector::store::WriterDropped> {
    let warn = |m: String| log::warn!("{m}");
    tokio::try_join!(
        ready_or_warn("BasicAuthPolicy", basic.wait_until_ready(), warn),
        ready_or_warn("APIKeyAuthPolicy", api_key.wait_until_ready(), warn),
        ready_or_warn("JWTAuthPolicy", jwt.wait_until_ready(), warn),
        ready_or_warn("ExtAuthPolicy", ext.wait_until_ready(), warn),
    )?;
    fn keys<K: kube::Resource<DynamicType = ()> + Clone + 'static>(r: &kube::runtime::reflector::Store<K>) -> Vec<crate::store::NamespacedName> {
        live_names(r).into_iter().map(|(namespace, name)| crate::store::NamespacedName { namespace, name }).collect()
    }
    let mut polls: u64 = 0;
    loop {
        polls += 1;
        let listed = compiler::AuthPolicyKeys { basic: keys(basic), api_key: keys(api_key), jwt: keys(jwt), ext: keys(ext) };
        if compiler::auth_policies_stored(store, &listed) {
            return Ok(());
        }
        if polls.is_multiple_of(300) {
            log::warn!("first compile still waiting for auth policies to reach the store ({}s)", polls / 10);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Waits for `kind`'s reflector to finish its initial list, calling `warn`
/// every 30 s until it has, so a gate that never opens is never silent.
async fn ready_or_warn<F>(kind: &str, ready: F, mut warn: impl FnMut(String)) -> Result<(), kube::runtime::reflector::store::WriterDropped>
where
    F: std::future::Future<Output = Result<(), kube::runtime::reflector::store::WriterDropped>>,
{
    tokio::pin!(ready);
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(30), &mut ready).await {
            Ok(result) => return result,
            Err(_) => warn(format!(
                "first compile waiting: {kind} has not finished its initial list; check that its CRD is installed and that the controller's RBAC allows list and watch on it"
            )),
        }
    }
}

/// Remove entries from `map` whose (namespace, name) is no longer in the live set.
fn prune_map<V>(
    map: &dashmap::DashMap<crate::store::NamespacedName, V>,
    live: &std::collections::HashSet<(String, String)>,
    label: &str,
) -> usize {
    let stale: Vec<_> = map
        .iter()
        .filter(|entry| {
            let key = entry.key();
            !live.contains(&(key.namespace.clone(), key.name.clone()))
        })
        .map(|entry| entry.key().clone())
        .collect();
    for key in &stale {
        map.remove(key);
        log::info!("pruned stale {label} {key} from store");
    }
    stale.len()
}

/// Drop slices no longer in the cluster from `store.endpoint_slices` (and so
/// their pods from `store.endpoints`).
fn prune_endpoint_slices(store: &ConfigStore, live: &std::collections::HashSet<(String, String)>) -> usize {
    let stale: Vec<(String, String)> = store
        .services.endpoint_slices
        .iter()
        .flat_map(|e| e.value().keys().map(|slice| (e.key().namespace.clone(), slice.clone())).collect::<Vec<_>>())
        .filter(|key| !live.contains(key))
        .collect();
    for (namespace, slice) in &stale {
        reconcilers::endpointslice::forget(store, namespace, slice);
        log::info!("pruned stale EndpointSlice {namespace}/{slice} from store");
    }
    stale.len()
}

impl PruneReaders {
    /// One named wait per watched kind, for [`health::wait_listed`].
    fn list_waits(&self) -> Vec<health::ListWait<'_, kube::runtime::reflector::store::WriterDropped>> {
        vec![
            ("HTTPRoute", Box::pin(self.http_routes.wait_until_ready())),
            ("Gateway", Box::pin(self.gateways.wait_until_ready())),
            ("ListenerSet", Box::pin(self.listener_sets.wait_until_ready())),
            ("ReferenceGrant", Box::pin(self.reference_grants.wait_until_ready())),
            ("GRPCRoute", Box::pin(self.grpc_routes.wait_until_ready())),
            ("TLSRoute", Box::pin(self.tls_routes.wait_until_ready())),
            ("TCPRoute", Box::pin(self.tcp_routes.wait_until_ready())),
            ("UDPRoute", Box::pin(self.udp_routes.wait_until_ready())),
            ("TrafficPolicy", Box::pin(self.traffic_policies.wait_until_ready())),
            ("CircuitBreakerPolicy", Box::pin(self.circuit_breaker_policies.wait_until_ready())),
            ("ConnectionPolicy", Box::pin(self.connection_policies.wait_until_ready())),
            ("BasicAuthPolicy", Box::pin(self.basic_auth_policies.wait_until_ready())),
            ("APIKeyAuthPolicy", Box::pin(self.api_key_auth_policies.wait_until_ready())),
            ("JWTAuthPolicy", Box::pin(self.jwt_auth_policies.wait_until_ready())),
            ("ExtAuthPolicy", Box::pin(self.ext_auth_policies.wait_until_ready())),
            ("RequestFilter", Box::pin(self.request_filters.wait_until_ready())),
            ("IdentityProvider", Box::pin(self.identity_providers.wait_until_ready())),
            ("OIDCClient", Box::pin(self.oidc_clients.wait_until_ready())),
            ("Agent", Box::pin(self.agents.wait_until_ready())),
            ("IPAllowlistPolicy", Box::pin(self.ip_allowlist_policies.wait_until_ready())),
            ("RequestBodySizeLimitPolicy", Box::pin(self.request_body_size_limit_policies.wait_until_ready())),
            ("HealthCheckPolicy", Box::pin(self.health_check_policies.wait_until_ready())),
            ("BackendTLSPolicy", Box::pin(self.backend_tls_policies.wait_until_ready())),
            ("AIProvider", Box::pin(self.ai_providers.wait_until_ready())),
            ("AIRoute", Box::pin(self.ai_routes.wait_until_ready())),
            ("AIUsagePolicy", Box::pin(self.ai_usage_policies.wait_until_ready())),
            ("Secret", Box::pin(self.secrets.names.wait_until_ready())),
            ("ConfigMap", Box::pin(self.config_maps.names.wait_until_ready())),
            ("GatewayClass", Box::pin(self.gateway_classes.wait_until_ready())),
            ("EndpointSlice", Box::pin(self.endpoint_slices.wait_until_ready())),
        ]
    }

    /// One prune cycle. Returns how many entries were removed.
    fn prune(&self, store: &ConfigStore) -> usize {
        let mut pruned = 0;
        pruned += prune_map(&store.routes.http_routes, &live_names(&self.http_routes), "HTTPRoute");
        pruned += prune_map(&store.gw.gateways, &live_names(&self.gateways), "Gateway");
        pruned += prune_map(&store.gw.listener_sets, &live_names(&self.listener_sets), "ListenerSet");
        pruned += prune_map(&store.reference_grants, &live_names(&self.reference_grants), "ReferenceGrant");
        pruned += prune_map(&store.routes.grpc_routes, &live_names(&self.grpc_routes), "GRPCRoute");
        pruned += prune_map(&store.routes.tls_routes, &live_names(&self.tls_routes), "TLSRoute");
        pruned += prune_map(&store.routes.tcp_routes, &live_names(&self.tcp_routes), "TCPRoute");
        pruned += prune_map(&store.routes.udp_routes, &live_names(&self.udp_routes), "UDPRoute");
        let live_traffic = live_names(&self.traffic_policies);
        let stale_traffic: Vec<_> = store.policies.traffic_policies.iter().map(|e| e.key().clone()).filter(|k| !live_traffic.contains(&(k.namespace.clone(), k.name.clone()))).collect();
        for k in stale_traffic {
            pruned += usize::from(reconcilers::traffic_policy::forget(store, &k.namespace, &k.name));
        }
        pruned += prune_map(&store.policies.circuit_breaker_policies, &live_names(&self.circuit_breaker_policies), "CircuitBreakerPolicy");
        pruned += prune_map(&store.policies.connection_policies, &live_names(&self.connection_policies), "ConnectionPolicy");
        pruned += prune_map(&store.policies.basic_auth_policies, &live_names(&self.basic_auth_policies), "BasicAuthPolicy");
        pruned += prune_map(&store.policies.api_key_auth_policies, &live_names(&self.api_key_auth_policies), "ApiKeyAuthPolicy");
        pruned += prune_map(&store.policies.jwt_auth_policies, &live_names(&self.jwt_auth_policies), "JWTAuthPolicy");
        pruned += prune_map(&store.policies.ext_auth_policies, &live_names(&self.ext_auth_policies), "ExtAuthPolicy");
        pruned += prune_map(&store.policies.request_filters, &live_names(&self.request_filters), "RequestFilter");
        // Not awaited with the rest: the kind may be unlistable (see
        // `gateway_parameters::mark_synced`), which must not stop pruning.
        if reconcilers::gateway_parameters::sync_state(store) == reconcilers::gateway_parameters::SyncState::Synced {
            let live_params = live_names(&self.gateway_parameters);
            let stale_params: Vec<_> = store.gw.gateway_parameters.iter().map(|e| e.key().clone()).filter(|k| !live_params.contains(&(k.namespace.clone(), k.name.clone()))).collect();
            for k in stale_params {
                pruned += usize::from(reconcilers::gateway_parameters::forget(store, &k.namespace, &k.name));
            }
        }
        // These two clean up after themselves (issuer keys, portus-idp's config).
        let live_idps = live_names(&self.identity_providers);
        let stale_idps: Vec<_> = store.idp.identity_providers.iter().map(|e| e.key().clone()).filter(|k| !live_idps.contains(&(k.namespace.clone(), k.name.clone()))).collect();
        for k in stale_idps {
            pruned += usize::from(reconcilers::identity_provider::forget(store, &k.namespace, &k.name));
        }
        let live_clients = live_names(&self.oidc_clients);
        let stale_clients: Vec<_> = store.idp.oidc_clients.iter().map(|e| e.key().clone()).filter(|k| !live_clients.contains(&(k.namespace.clone(), k.name.clone()))).collect();
        for k in stale_clients {
            pruned += usize::from(reconcilers::oidc_client::forget(store, &k.namespace, &k.name));
        }
        let live_agents = live_names(&self.agents);
        let stale_agents: Vec<_> = store.idp.agents.iter().map(|e| e.key().clone()).filter(|k| !live_agents.contains(&(k.namespace.clone(), k.name.clone()))).collect();
        for k in stale_agents {
            pruned += usize::from(reconcilers::agent::forget(store, &k.namespace, &k.name));
        }
        pruned += prune_map(&store.policies.ip_allowlist_policies, &live_names(&self.ip_allowlist_policies), "IPAllowlistPolicy");
        pruned += prune_map(&store.policies.request_body_size_limit_policies, &live_names(&self.request_body_size_limit_policies), "RequestBodySizeLimitPolicy");
        pruned += prune_map(&store.policies.health_check_policies, &live_names(&self.health_check_policies), "HealthCheckPolicy");
        pruned += prune_map(&store.policies.backend_tls_policies, &live_names(&self.backend_tls_policies), "BackendTLSPolicy");
        pruned += prune_map(&store.ai.ai_providers, &live_names(&self.ai_providers), "AIProvider");
        pruned += prune_map(&store.ai.ai_routes, &live_names(&self.ai_routes), "AIRoute");
        pruned += prune_map(&store.ai.ai_usage_policies, &live_names(&self.ai_usage_policies), "AIUsagePolicy");
        // Secret and ConfigMap data is dropped by their watch only (a delete,
        // a relist, or nothing referencing it), which tells the state built
        // from it; the name store may also lag an `ensure` that just fetched.
        pruned += self.secrets.prune_unreferenced(store);
        pruned += self.config_maps.prune_unreferenced(store);
        pruned += prune_endpoint_slices(store, &live_names(&self.endpoint_slices));

        // GatewayClass is cluster-scoped and keyed by name.
        let live_gc: std::collections::HashSet<String> = {
            use kube::ResourceExt;
            self.gateway_classes.state().iter().map(|gc| gc.name_any()).collect()
        };
        let stale: Vec<String> = store
            .gw.gateway_classes
            .iter()
            .filter(|entry| !live_gc.contains(entry.key()))
            .map(|entry| entry.key().clone())
            .collect();
        for key in &stale {
            store.gw.gateway_classes.remove(key);
            log::info!("pruned stale GatewayClass {key} from store");
        }
        pruned + stale.len()
    }
}

/// True when `gw.spec.tls.frontend` names ConfigMap `ns/name` as a CA source
/// (default or any per-port block; refs without a namespace are in the
/// Gateway's namespace).
fn gateway_references_ca_config_map(gw: &Gateway, ns: &str, name: &str) -> bool {
    let Some(frontend) = gw.spec.tls.as_ref().and_then(|t| t.frontend.as_ref()) else {
        return false;
    };
    let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
    std::iter::once(&frontend.default)
        .chain(frontend.per_port.iter().map(|pp| &pp.tls))
        .filter_map(|cfg| cfg.validation.as_ref())
        .flat_map(|v| v.ca_certificate_refs.iter())
        .any(|r| {
            r.name == name
                && r.group.is_empty()
                && (r.kind.is_empty() || r.kind == "ConfigMap")
                && r.namespace.as_deref().unwrap_or(gw_ns) == ns
        })
}

/// True when BackendTLSPolicy `p` names ConfigMap `ns/name` as a CA bundle.
fn backend_tls_policy_references_ca_config_map(p: &BackendTLSPolicy, ns: &str, name: &str) -> bool {
    p.metadata.namespace.as_deref() == Some(ns)
        && p.spec.validation.ca_certificate_refs.iter().any(|r| r.name == name && (r.kind.is_empty() || r.kind == "ConfigMap") && r.group.is_empty())
}

/// The controller shape shared by every route kind: its own watch plus the
/// store events its status depends on (`triggers::routes_for`).
fn route_controller<K>(client: &kube::Client, store: &Arc<ConfigStore>) -> Controller<K>
where
    K: RouteRefs + std::fmt::Debug + serde::de::DeserializeOwned,
{
    let ctrl = spec_controller::<K>(client);
    let reader = ctrl.store();
    ctrl.reconcile_on(on_events(store, reader, |event, reader| routes_for(event, &reader.state())))
}

/// The controller shape shared by every single-target policy kind
/// (`triggers::policies_for`).
fn policy_controller<K>(client: &kube::Client, store: &Arc<ConfigStore>) -> Controller<K>
where
    K: PolicyRefs + std::fmt::Debug + serde::de::DeserializeOwned,
{
    let ctrl = spec_controller::<K>(client);
    let reader = ctrl.store();
    ctrl.reconcile_on(on_events(store, reader, |event, reader| policies_for(event, &reader.state())))
}

/// Eviction hook for a route kind: drop the state and tell its parents.
fn gone_route<S>(map: fn(&ConfigStore) -> &dashmap::DashMap<crate::store::NamespacedName, S>, kind: RouteKind) -> registry::Gone
where
    S: crate::store::RouteState + Send + Sync + 'static,
{
    Arc::new(move |store, ns, name| {
        let key = crate::store::NamespacedName { namespace: ns.unwrap_or_default().to_string(), name: name.to_string() };
        reconcilers::remove_route(store, map(store), kind, &key)
    })
}

/// Eviction hook for a policy kind: drop the state and tell its siblings.
fn gone_policy<S>(kind: &'static str, map: fn(&ConfigStore) -> &dashmap::DashMap<crate::store::NamespacedName, S>) -> registry::Gone
where
    S: reconcilers::policy_common::PolicyState + Send + Sync + 'static,
{
    Arc::new(move |store, ns, name| {
        let key = crate::store::NamespacedName { namespace: ns.unwrap_or_default().to_string(), name: name.to_string() };
        match store.remove_and_notify(map(store), &key) {
            Some((_, gone)) => {
                store.publish(Event::Policy { kind, key, target: gone.target().clone() });
                true
            }
            None => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_grpc_listen_port_comes_from_portus_grpc_port() {
        for (port, want) in [(None, Ok("[::]:50051")), (Some("6000"), Ok("[::]:6000")), (Some("0"), Err(())), (Some("70000"), Err(())), (Some("grpc"), Err(()))] {
            let got = super::grpc_listen_addr(port);
            match want {
                Ok(addr) => assert_eq!(got, Ok(addr.parse().unwrap()), "{port:?}"),
                Err(()) => assert!(got.unwrap_err().contains("PORTUS_GRPC_PORT"), "{port:?}"),
            }
        }
    }

    /// The first-compile gate names the kind it waits for while it waits,
    /// not only once it is ready.
    #[tokio::test(start_paused = true)]
    async fn the_auth_gate_warns_while_a_kind_has_not_listed() {
        let warned = std::cell::RefCell::new(Vec::new());
        let (listed, ready) = tokio::sync::oneshot::channel::<()>();
        let wait = ready_or_warn("JWTAuthPolicy", async move { ready.await.map_err(|_| unreachable!("sender kept")) }, |m| warned.borrow_mut().push(m));
        tokio::pin!(wait);
        assert!(tokio::time::timeout(std::time::Duration::from_secs(61), &mut wait).await.is_err(), "not listed yet");
        assert_eq!(warned.borrow().len(), 2, "one warning per 30 s");
        assert!(warned.borrow()[0].contains("JWTAuthPolicy") && warned.borrow()[0].contains("CRD"), "{:?}", warned.borrow());
        listed.send(()).unwrap();
        assert!(wait.await.is_ok());
        assert_eq!(warned.borrow().len(), 2, "no warning once listed");
    }
}

#[cfg(test)]
mod prune_tests {
    use super::*;
    use crate::store::{NamespacedName, SecretState};

    fn empty<K: kube::Resource<DynamicType = ()> + Clone + 'static>() -> kube::runtime::reflector::Store<K> {
        kube::runtime::reflector::store().0
    }

    /// Secret and ConfigMap data is the watch's to drop: the periodic prune
    /// leaves a referenced object alone even when the name store has not
    /// listed it (an `ensure` just fetched it). Only the watch's drops clear
    /// the state built from the data (a BackendTLSPolicy's PEM).
    #[test]
    fn the_periodic_prune_leaves_referenced_data_to_its_watch() {
        let store = ConfigStore::new();
        let key = |name: &str| NamespacedName { namespace: "ns".into(), name: name.into() };
        store.referenced.config_maps.insert(key("ca"), SecretState { data: [("ca.crt".to_string(), "PEM".to_string())].into() });
        store.referenced.secrets.insert(key("cert"), SecretState { data: Default::default() });
        let referenced = |name: &'static str| -> crate::reconcilers::referenced::References {
            Arc::new(move |_| std::collections::HashSet::from([NamespacedName { namespace: "ns".into(), name: name.into() }]))
        };
        let readers = PruneReaders {
            http_routes: empty(),
            gateways: empty(),
            listener_sets: empty(),
            reference_grants: empty(),
            grpc_routes: empty(),
            tls_routes: empty(),
            tcp_routes: empty(),
            udp_routes: empty(),
            traffic_policies: empty(),
            circuit_breaker_policies: empty(),
            connection_policies: empty(),
            basic_auth_policies: empty(),
            api_key_auth_policies: empty(),
            jwt_auth_policies: empty(),
            ext_auth_policies: empty(),
            request_filters: empty(),
            gateway_parameters: empty(),
            identity_providers: empty(),
            oidc_clients: empty(),
            agents: empty(),
            ip_allowlist_policies: empty(),
            request_body_size_limit_policies: empty(),
            health_check_policies: empty(),
            backend_tls_policies: empty(),
            ai_providers: empty(),
            ai_routes: empty(),
            ai_usage_policies: empty(),
            secrets: Arc::new(Watched::unwatched(referenced("cert"))),
            config_maps: Arc::new(Watched::unwatched(referenced("ca"))),
            gateway_classes: empty(),
            endpoint_slices: empty(),
        };
        readers.prune(&store);
        assert!(store.referenced.config_maps.contains_key(&key("ca")), "the CA stays while it is referenced");
        assert!(store.referenced.secrets.contains_key(&key("cert")), "the certificate too");
    }
}
