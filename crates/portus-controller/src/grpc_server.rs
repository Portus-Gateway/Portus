use std::sync::Arc;

use futures::{Stream, StreamExt};
use portus_types::proto::portus::config::v1::config_distribution_server::ConfigDistribution;
use portus_types::{AppliedAck, AppliedReport, CompiledConfig, ConfigRequest};
use std::pin::Pin;
use tokio::sync::watch;
use tokio_stream::wrappers::WatchStream;
use tonic::{Request, Response, Status};

use crate::store::{ConfigStore, NamespacedName};

/// Gateway a data plane says it is dedicated to; None for a shared data plane.
fn gateway_ref(namespace: &str, name: &str) -> Option<NamespacedName> {
    if namespace.is_empty() || name.is_empty() {
        None
    } else {
        Some(NamespacedName {
            namespace: namespace.to_string(),
            name: name.to_string(),
        })
    }
}

pub struct ConfigServer {
    pub tx: watch::Sender<CompiledConfig>,
    pub store: Arc<ConfigStore>,
    /// The controller's own TLS material: signs each slice's ledger grant.
    pub grants: Arc<portus_types::mtls::TlsMaterial>,
}

/// How long a config stream stays open, ±20 % per stream (so pods that
/// connected together after a controller restart do not reconnect together).
/// The data plane then reconnects with a fresh handshake, so a stream
/// authorized by a CA that was since removed, or by a certificate that was
/// since replaced, ends within 36 minutes, and it gets a freshly signed
/// grant. A reconnect costs one handshake and one slice per pod per half
/// hour; the data plane keeps serving its last config meanwhile.
pub const MAX_STREAM_AGE: std::time::Duration = std::time::Duration::from_secs(1800);

/// How long a ledger grant is valid. Every slice carries a fresh one, so this
/// only matters when the controller is down: a data plane keeps its
/// cross-namespace budgets for a day, then falls back to its own namespace.
const GRANT_TTL_SECS: i64 = 24 * 3600;

/// The slice's ledger grant: the namespaces of the AIUsagePolicies on its
/// routes (an AIRoute's budget lives in the AIRoute's namespace) and the
/// hosts of its AI routes, which its usage rows may name. Empty when
/// signing fails, which leaves the data plane its own namespace only.
fn ledger_grant(signer: &portus_types::mtls::TlsMaterial, gateway: &NamespacedName, slice: &CompiledConfig) -> Vec<u8> {
    let namespaces: std::collections::BTreeSet<String> = slice
        .routes
        .iter()
        .filter_map(|r| r.ai_budget.as_ref()?.policy.split_once('/').map(|(ns, _)| ns.to_string()))
        .filter(|ns| *ns != gateway.namespace)
        .collect();
    let hosts: std::collections::BTreeSet<String> =
        slice.routes.iter().filter(|r| !r.ai_dialect.is_empty() || !r.ai_federation.is_empty()).map(|r| r.host.clone()).collect();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    signer.sign_grant((&gateway.namespace, &gateway.name), namespaces.into_iter().collect(), hosts.into_iter().collect(), now + GRANT_TTL_SECS).unwrap_or_else(|e| {
        log::error!("no ledger grant for Gateway {gateway}: {e}; its data plane is limited to its own namespace's budgets");
        Vec::new()
    })
}

static REFUSED_LOG: portus_types::mtls::LogLimit = portus_types::mtls::LogLimit::new(std::time::Duration::from_secs(10));

impl ConfigServer {
    /// The caller's client certificate must name `gateway`: what the request
    /// body says is never trusted on its own.
    fn authorize<T>(request: &Request<T>, gateway: &NamespacedName) -> Result<(), Status> {
        let (namespace, name) = portus_types::mtls::peer_gateway(request)?;
        if namespace == gateway.namespace && name == gateway.name {
            return Ok(());
        }
        if let Some(held) = REFUSED_LOG.allow() {
            log::warn!("refused data plane of Gateway {namespace}/{name} asking for Gateway {gateway} ({held} similar refusals held back)");
        }
        Err(Status::permission_denied(format!("this client certificate is for Gateway {namespace}/{name}, not {gateway}")))
    }
}

/// When a stream opened now must end: at [`MAX_STREAM_AGE`] (jittered), or when the
/// client certificate it was opened with expires, whichever is first.
fn stream_deadline<T>(request: &Request<T>) -> Result<tokio::time::Instant, Status> {
    let not_after = portus_types::mtls::peer(request)?.not_after;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let left = std::time::Duration::from_secs(not_after.saturating_sub(now).max(0) as u64);
    let age = MAX_STREAM_AGE.mul_f64(rand::random_range(0.8..1.2));
    Ok(tokio::time::Instant::now() + left.min(age))
}

/// Removes the data plane from the store when its config stream ends (pod
/// gone, connection dropped). Lives inside the stream so it fires exactly when
/// tonic drops the response stream.
struct DataPlaneSession {
    store: Arc<ConfigStore>,
    gateway: NamespacedName,
    node_id: String,
}

impl Drop for DataPlaneSession {
    fn drop(&mut self) {
        log::info!("data plane disconnected: gateway={}, node_id={}", self.gateway, self.node_id);
        self.store.forget_data_plane(&self.gateway, &self.node_id);
    }
}

/// Attach a [`DataPlaneSession`] to a stream so it is dropped with it.
fn with_session<S>(stream: S, session: DataPlaneSession) -> impl Stream<Item = S::Item>
where
    S: Stream + Unpin,
{
    futures::stream::unfold((stream, session), |(mut stream, session)| async move {
        let item = stream.next().await?;
        Some((item, (stream, session)))
    })
}

#[tonic::async_trait]
impl ConfigDistribution for ConfigServer {
    type StreamConfigStream = Pin<Box<dyn Stream<Item = Result<CompiledConfig, Status>> + Send>>;

    async fn stream_config(
        &self,
        request: Request<ConfigRequest>,
    ) -> Result<Response<Self::StreamConfigStream>, Status> {
        let Some(gateway) = gateway_ref(&request.get_ref().gateway_namespace, &request.get_ref().gateway_name) else {
            return Err(Status::invalid_argument(
                "ConfigRequest must name the Gateway this data plane serves (gateway_namespace/gateway_name)",
            ));
        };
        Self::authorize(&request, &gateway)?;
        let deadline = stream_deadline(&request)?;
        let req = request.into_inner();
        log::info!(
            "data plane connected: node_id={}, gateway={}/{}, schema_version={}, last_applied_fingerprint={:#x}",
            req.node_id,
            gateway.namespace,
            gateway.name,
            req.schema_version,
            req.last_applied_fingerprint,
        );

        let our_major = portus_types::SCHEMA_VERSION.split('.').next();
        if req.schema_version.split('.').next() != our_major {
            return Err(Status::failed_precondition(format!(
                "schema version {:?} is incompatible with {}: run a data plane of this controller's release",
                req.schema_version,
                portus_types::SCHEMA_VERSION
            )));
        }

        if self.store.accepts_data_plane(&gateway, &req.node_id) {
            // A reconnecting data plane tells us what it is running right now;
            // that is a Programmed ACK for that content.
            self.store
                .record_applied(&req.node_id, gateway.clone(), req.last_applied_fingerprint);
        } else {
            log::warn!(
                "not tracking data plane node_id '{}' of Gateway {gateway}: max {} nodes per Gateway reached",
                req.node_id,
                ConfigStore::MAX_NODES_PER_GATEWAY
            );
        }

        // WatchStream::new yields the current value immediately, then yields
        // on each subsequent change. This replaces the old broadcast+initial-config
        // pattern — the data plane always gets the latest config on connect, and
        // can never miss an update (watch never lags).
        let rx = self.tx.subscribe();
        let session = DataPlaneSession {
            store: Arc::clone(&self.store),
            gateway: gateway.clone(),
            node_id: req.node_id.clone(),
        };
        // Stream only this Gateway's slice, with the slice's own fingerprint so
        // unrelated Gateways never churn it. The stream ends at its deadline,
        // and at the first compile after the Gateway is deleted.
        let (store, deleted, signer) = (Arc::clone(&self.store), gateway.clone(), Arc::clone(&self.grants));
        let slices = WatchStream::new(rx)
            .take_while(move |cfg| {
                let gone = cfg.version != 0 && !store.gateways.contains_key(&deleted);
                if gone {
                    log::info!("Gateway {deleted} deleted: closing its config stream");
                }
                std::future::ready(!gone)
            })
            .map(move |cfg| {
                if cfg.version == 0 {
                    return Ok(cfg); // sentinel "no config yet"
                }
                let mut slice = crate::compiler::scope_config(&cfg, &gateway.namespace, &gateway.name);
                slice.ledger_grant = ledger_grant(&signer, &gateway, &slice);
                Ok(slice)
            })
            .take_until(tokio::time::sleep_until(deadline));
        Ok(Response::new(Box::pin(with_session(Box::pin(slices), session))))
    }

    async fn report_applied(
        &self,
        request: Request<AppliedReport>,
    ) -> Result<Response<AppliedAck>, Status> {
        let Some(gateway) = gateway_ref(&request.get_ref().gateway_namespace, &request.get_ref().gateway_name) else {
            return Err(Status::invalid_argument(
                "AppliedReport must name the Gateway this data plane serves (gateway_namespace/gateway_name)",
            ));
        };
        Self::authorize(&request, &gateway)?;
        let report = request.into_inner();
        if report.refused_fingerprint != 0 {
            log::warn!(
                "data plane {} (gateway {}) refused config fingerprint {:#x}: {}; it serves {:#x}",
                report.node_id, gateway, report.refused_fingerprint, report.refused_reason, report.fingerprint
            );
            if report.fingerprint == 0 {
                return Ok(Response::new(AppliedAck {}));
            }
        }
        if report.fingerprint == 0 {
            return Err(Status::invalid_argument("fingerprint must be non-zero"));
        }
        if !self.store.record_applied(&report.node_id, gateway, report.fingerprint) {
            return Err(Status::resource_exhausted(format!(
                "max {} data plane nodes per Gateway reached",
                ConfigStore::MAX_NODES_PER_GATEWAY
            )));
        }
        log::debug!(
            "data plane {} applied config v{} (fingerprint {:#x}); programmed={}",
            report.node_id,
            report.version,
            report.fingerprint,
            self.store.is_programmed()
        );
        Ok(Response::new(AppliedAck {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gw(ns: &str, name: &str) -> NamespacedName {
        NamespacedName { namespace: ns.into(), name: name.into() }
    }

    /// What a request carries after `mtls::incoming` accepted it.
    fn with_peer<T>(msg: T, gateway: Option<(&str, &str)>, not_after: i64) -> Request<T> {
        let mut request = Request::new(msg);
        request.extensions_mut().insert(portus_types::mtls::Peer { gateway: gateway.map(|(ns, n)| (ns.into(), n.into())), not_after });
        request
    }

    /// The controller's TLS material, signing grants.
    fn test_grants() -> Arc<portus_types::mtls::TlsMaterial> {
        use portus_types::mtls::testing::*;
        let ca = TestCa::new("ca");
        let (cert, key) = ca.leaf(&["controller"], &[]);
        portus_types::mtls::TlsMaterial::load(files(&write_dir("grants", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap()
    }

    fn in_a_year() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 + 365 * 86_400
    }

    /// Requests the Gateway the message names, with that Gateway's certificate.
    trait NamesGateway {
        fn gateway(&self) -> (&str, &str);
    }
    impl NamesGateway for ConfigRequest {
        fn gateway(&self) -> (&str, &str) {
            (&self.gateway_namespace, &self.gateway_name)
        }
    }
    impl NamesGateway for AppliedReport {
        fn gateway(&self) -> (&str, &str) {
            (&self.gateway_namespace, &self.gateway_name)
        }
    }
    fn signed<T: NamesGateway>(msg: T) -> Request<T> {
        let (ns, name) = msg.gateway();
        let gateway = (ns.to_string(), name.to_string());
        with_peer(msg, Some((&gateway.0, &gateway.1)), in_a_year())
    }

    #[tokio::test]
    async fn test_stream_config_watch() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store.gateways.insert(gw("ns", "gw"), Default::default());
        let server = ConfigServer {
            grants: test_grants(),
            tx: tx.clone(),
            store: Arc::clone(&store),
        };

        let request = signed(ConfigRequest {
            node_id: "test-node".to_string(),
            last_known_version: 0,
            schema_version: portus_types::SCHEMA_VERSION.to_string(),
            last_applied_fingerprint: 0,
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
        });

        let response = server.stream_config(request).await.unwrap();
        let mut stream = response.into_inner();

        // WatchStream yields the current (default) value immediately
        let initial = futures::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(initial.version, 0); // default config

        // Send a real config
        let config = CompiledConfig {
            schema_version: "1.0.0".to_string(),
            version: 42,
            ..Default::default()
        };
        tx.send(config).unwrap();

        // Client should receive it
        let received = futures::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.version, 42);
        assert_eq!(received.schema_version, "1.0.0");
    }

    #[tokio::test]
    async fn test_stream_config_records_applied_fingerprint_on_connect() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store
            .compiled_fingerprint
            .store(0x5150, std::sync::atomic::Ordering::Release);
        store.compiled_gateway_fingerprints.insert(
            crate::store::NamespacedName { namespace: "ns".into(), name: "gw".into() },
            0x5150,
        );

        let server = ConfigServer {
            grants: test_grants(),
            tx: tx.clone(),
            store: Arc::clone(&store),
        };

        let request = signed(ConfigRequest {
            node_id: "test-node".to_string(),
            last_known_version: 0,
            schema_version: portus_types::SCHEMA_VERSION.to_string(),
            last_applied_fingerprint: 0x5150,
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
        });

        let _response = server.stream_config(request).await.unwrap();

        assert_eq!(store.data_plane_applied.get(&(gw("ns", "gw"), "test-node".to_string())).unwrap().value().fingerprint, 0x5150);
        assert!(store.is_programmed());
    }

    #[tokio::test]
    async fn test_stream_config_scopes_to_the_requesting_gateway() {
        use portus_types::{Listener, RouteConfig};
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store.gateways.insert(gw("ns", "a"), Default::default());
        let server = ConfigServer {
            grants: test_grants(),
            tx: tx.clone(),
            store: Arc::clone(&store),
        };
        let request = signed(ConfigRequest {
            node_id: "dp-a".to_string(),
            last_known_version: 0,
            schema_version: portus_types::SCHEMA_VERSION.to_string(),
            last_applied_fingerprint: 0,
            gateway_namespace: "ns".to_string(),
            gateway_name: "a".to_string(),
        });
        let mut stream = server.stream_config(request).await.unwrap().into_inner();
        let sentinel = futures::StreamExt::next(&mut stream).await.unwrap().unwrap();
        assert_eq!(sentinel.version, 0);

        let mk_route = |gw: &str, svc: &str| RouteConfig {
            host: "*".into(),
            service_name: svc.into(),
            port: 8080,
            gateway_namespace: "ns".into(),
            gateway_name: gw.into(),
            ..Default::default()
        };
        let mk_listener = |gw: &str| Listener {
            name: "http".into(),
            port: 80,
            protocol: "HTTP".into(),
            gateway_namespace: "ns".into(),
            gateway_name: gw.into(),
            ..Default::default()
        };
        tx.send(CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 7,
            fingerprint: 0xffff,
            routes: vec![mk_route("a", "svc-a"), mk_route("b", "svc-b")],
            listeners: vec![mk_listener("a"), mk_listener("b")],
            ..Default::default()
        })
        .unwrap();
        let scoped = futures::StreamExt::next(&mut stream).await.unwrap().unwrap();
        assert_eq!(scoped.version, 7);
        assert_eq!(scoped.routes.len(), 1);
        assert_eq!(scoped.routes[0].service_name, "svc-a");
        assert_eq!(scoped.listeners.len(), 1);
        assert_ne!(scoped.fingerprint, 0xffff, "slice carries its own fingerprint");
        assert_ne!(scoped.fingerprint, 0);
    }

    #[tokio::test]
    async fn test_dropping_the_stream_forgets_the_data_plane() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store
            .compiled_fingerprint
            .store(0x77, std::sync::atomic::Ordering::Release);
        store.compiled_gateway_fingerprints.insert(
            crate::store::NamespacedName { namespace: "ns".into(), name: "gw".into() },
            0x77,
        );
        let server = ConfigServer {
            grants: test_grants(),
            tx: tx.clone(),
            store: Arc::clone(&store),
        };
        let request = signed(ConfigRequest {
            node_id: "dp-gone".to_string(),
            last_known_version: 0,
            schema_version: portus_types::SCHEMA_VERSION.to_string(),
            last_applied_fingerprint: 0x77,
            gateway_namespace: "ns".to_string(),
            gateway_name: "gw".to_string(),
        });
        let mut stream = server.stream_config(request).await.unwrap().into_inner();
        let _ = futures::StreamExt::next(&mut stream).await;
        assert!(store.is_programmed());

        drop(stream);

        assert!(store.data_plane_applied.is_empty(), "node forgotten on disconnect");
        assert!(!store.is_programmed());
    }

    #[tokio::test]
    async fn test_report_applied_updates_programmed_state() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store
            .compiled_fingerprint
            .store(0xbeef, std::sync::atomic::Ordering::Release);
        store.compiled_gateway_fingerprints.insert(
            crate::store::NamespacedName { namespace: "ns".into(), name: "gw".into() },
            0xbeef,
        );
        let server = ConfigServer {
            grants: test_grants(),
            tx,
            store: Arc::clone(&store),
        };

        // Stale content: recorded, not programmed.
        server
            .report_applied(signed(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0xdead,
                version: 3,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert!(!store.is_programmed());

        // Current content: programmed.
        server
            .report_applied(signed(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0xbeef,
                version: 4,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert!(store.is_programmed());

        // A report that names no Gateway is rejected.
        let err = server
            .report_applied(signed(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0xbeef,
                version: 5,
                gateway_namespace: String::new(),
                gateway_name: String::new(),
                ..Default::default()
            }))
            .await
            .expect_err("rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Zero is not a fingerprint.
        let err = server
            .report_applied(signed(AppliedReport {
                node_id: "dp-1".into(),
                fingerprint: 0,
                version: 4,
                gateway_namespace: "ns".into(),
                gateway_name: "gw".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    /// A controller serving mTLS on a loopback port, and a client channel
    /// presenting a certificate for Gateway `ns/<client_gateway>`.
    async fn mtls_pair(client_gateway: &str) -> (Arc<ConfigStore>, tonic::transport::Channel) {
        use portus_types::mtls::{self, testing::*};
        use portus_types::proto::portus::config::v1::config_distribution_server::ConfigDistributionServer;
        let ca = TestCa::new("ca");
        let (cert, key) = ca.leaf(&["controller"], &[]);
        let server_tls = mtls::TlsMaterial::load(files(&write_dir("ctl", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap();
        let (cert, key) = ca.leaf(&[], &[&mtls::gateway_uri("ns", client_gateway)]);
        let client_tls = mtls::TlsMaterial::load(files(&write_dir("dp", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer { tx, store: Arc::clone(&store), grants: Arc::clone(&server_tls) };
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(ConfigDistributionServer::new(server))
                .serve_with_incoming(mtls::incoming(listener, server_tls.server_config(), mtls::DEFAULT_HANDSHAKES_PER_ADDRESS)),
        );
        let connector = mtls::Connector::new(client_tls.client_config(), "controller").unwrap();
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect_with_connector(connector)
            .await
            .unwrap();
        (store, channel)
    }

    #[tokio::test]
    async fn test_a_gateway_certificate_cannot_ask_for_another_gateway() {
        use portus_types::proto::portus::config::v1::config_distribution_client::ConfigDistributionClient;
        let (store, channel) = mtls_pair("a").await;
        let mut client = ConfigDistributionClient::new(channel);
        let ask = |gateway: &str| ConfigRequest {
            node_id: format!("dp-{gateway}"),
            schema_version: "1.0.0".into(),
            gateway_namespace: "ns".into(),
            gateway_name: gateway.into(),
            ..Default::default()
        };
        let report = |gateway: &str| AppliedReport {
            node_id: format!("dp-{gateway}"),
            fingerprint: 0x1,
            version: 1,
            gateway_namespace: "ns".into(),
            gateway_name: gateway.into(),
            ..Default::default()
        };

        let Err(err) = client.stream_config(ask("b")).await else { panic!("A's certificate must not stream B's config") };
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err}");
        let err = client.report_applied(report("b")).await.expect_err("A's certificate must not report for B");
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err}");
        assert!(store.data_plane_applied.is_empty(), "nothing recorded for B");

        // Its own Gateway is served.
        let mut stream = client.stream_config(ask("a")).await.unwrap().into_inner();
        assert_eq!(stream.message().await.unwrap().unwrap().version, 0);
        client.report_applied(report("a")).await.unwrap();
    }

    #[tokio::test]
    async fn test_stream_config_rejects_a_data_plane_without_a_gateway() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer { tx, store: Arc::clone(&store), grants: test_grants() };
        let request = signed(ConfigRequest {
            node_id: "anon".to_string(),
            last_known_version: 0,
            schema_version: portus_types::SCHEMA_VERSION.to_string(),
            last_applied_fingerprint: 0,
            gateway_namespace: String::new(),
            gateway_name: String::new(),
        });
        let err = server.stream_config(request).await.err().expect("must be rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(store.data_plane_applied.is_empty());
    }

    #[tokio::test]
    async fn test_stream_config_refuses_a_missing_or_other_major_schema_version() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let server = ConfigServer { tx, store: Arc::new(ConfigStore::new()), grants: test_grants() };
        for (schema, refused) in [("", true), ("2.0.0", true), ("0.9.0", true), ("1.0.0", false), (portus_types::SCHEMA_VERSION, false)] {
            let request = signed(ConfigRequest {
                node_id: "dp".to_string(),
                schema_version: schema.to_string(),
                gateway_namespace: "ns".to_string(),
                gateway_name: "gw".to_string(),
                ..Default::default()
            });
            match server.stream_config(request).await {
                Ok(_) => assert!(!refused, "{schema:?} must be refused"),
                Err(e) => {
                    assert!(refused, "{schema:?} must be accepted: {e}");
                    assert_eq!(e.code(), tonic::Code::FailedPrecondition, "{schema:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn test_report_applied_accepts_a_refusal_and_records_what_still_serves() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        let server = ConfigServer { tx, store: Arc::clone(&store), grants: test_grants() };
        let refusal = |fingerprint| AppliedReport {
            node_id: "dp-1".into(),
            fingerprint,
            gateway_namespace: "ns".into(),
            gateway_name: "gw".into(),
            refused_fingerprint: 0xbad,
            refused_reason: "listener[0] (http): port is 0".into(),
            ..Default::default()
        };
        // Refused before anything was applied: accepted, nothing recorded.
        server.report_applied(signed(refusal(0))).await.unwrap();
        assert!(store.data_plane_applied.get(&(gw("ns", "gw"), "dp-1".to_string())).is_none());
        // Refused while serving 0xaa: 0xaa is what runs.
        server.report_applied(signed(refusal(0xaa))).await.unwrap();
        assert_eq!(store.data_plane_applied.get(&(gw("ns", "gw"), "dp-1".to_string())).unwrap().value().fingerprint, 0xaa);
    }

    fn ask(gateway: &str) -> ConfigRequest {
        ConfigRequest { node_id: format!("dp-{gateway}"), schema_version: "1.0.0".into(), gateway_namespace: "ns".into(), gateway_name: gateway.into(), ..Default::default() }
    }

    /// A deleted Gateway's streams close at the next compile; others stay.
    #[tokio::test]
    async fn test_deleting_a_gateway_closes_its_config_streams() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store.gateways.insert(gw("ns", "a"), Default::default());
        store.gateways.insert(gw("ns", "b"), Default::default());
        let server = ConfigServer { tx: tx.clone(), store: Arc::clone(&store), grants: test_grants() };
        let mut a = server.stream_config(signed(ask("a"))).await.unwrap().into_inner();
        let mut b = server.stream_config(signed(ask("b"))).await.unwrap().into_inner();
        assert_eq!(a.next().await.unwrap().unwrap().version, 0);
        assert_eq!(b.next().await.unwrap().unwrap().version, 0);

        store.gateways.remove(&gw("ns", "a"));
        tx.send(CompiledConfig { version: 2, ..Default::default() }).unwrap();
        assert!(a.next().await.is_none(), "a's stream ends");
        assert_eq!(b.next().await.unwrap().unwrap().version, 2, "b's carries on");
    }

    /// A stream ends when the certificate it was opened with expires, and at
    /// MAX_STREAM_AGE at the latest, so the data plane reconnects and its
    /// current certificate is checked again.
    #[tokio::test(start_paused = true)]
    async fn test_config_streams_end_at_certificate_expiry_or_max_age() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let lifetime = async |cert_left: i64| {
            let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
            let store = Arc::new(ConfigStore::new());
            store.gateways.insert(gw("ns", "a"), Default::default());
            let server = ConfigServer { tx, store, grants: test_grants() };
            let mut stream = server.stream_config(with_peer(ask("a"), Some(("ns", "a")), now + cert_left)).await.unwrap().into_inner();
            assert_eq!(stream.next().await.unwrap().unwrap().version, 0);
            let opened = tokio::time::Instant::now();
            assert!(stream.next().await.is_none());
            opened.elapsed().as_secs()
        };
        assert!((118..=122).contains(&lifetime(120).await), "a certificate with 2 minutes left ends the stream then");
        let mut ages = Vec::new();
        for _ in 0..8 {
            ages.push(lifetime(365 * 86_400).await);
        }
        assert!(ages.iter().all(|a| (24 * 60..=36 * 60).contains(a)), "30 min ± 20 %: {ages:?}");
        ages.dedup();
        assert!(ages.len() > 1, "each stream gets its own age: {ages:?}");
    }

    #[tokio::test]
    async fn test_a_call_without_a_gateway_certificate_is_refused() {
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let server = ConfigServer { tx, store: Arc::new(ConfigStore::new()), grants: test_grants() };
        for (request, code) in [
            (Request::new(ask("a")), tonic::Code::Unauthenticated),
            (with_peer(ask("a"), None, in_a_year()), tonic::Code::PermissionDenied),
        ] {
            let Err(err) = server.stream_config(request).await else { panic!("must be refused") };
            assert_eq!(err.code(), code, "{err}");
        }
    }

    /// Each slice carries a grant naming the namespaces of the budgets on its
    /// routes: attaching another namespace's AIRoute adds it, detaching drops it.
    #[tokio::test]
    async fn test_each_slice_carries_a_grant_for_the_namespaces_of_its_budgets() {
        use portus_types::mtls::{testing::*, TlsMaterial};
        use portus_types::{AiBudget, RouteConfig};
        let ca = TestCa::new("ca");
        let load = |dns: &str| {
            let (cert, key) = ca.leaf(&[dns], &[]);
            TlsMaterial::load(files(&write_dir(dns, &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap()
        };
        let (controller, ledger) = (load("controller"), load("ledger"));
        let (tx, _rx) = watch::channel::<CompiledConfig>(CompiledConfig::default());
        let store = Arc::new(ConfigStore::new());
        store.gateways.insert(gw("infra", "gw"), Default::default());
        let server = ConfigServer { tx: tx.clone(), store, grants: controller };
        let mut stream = server.stream_config(signed(ConfigRequest { gateway_namespace: "infra".into(), ..ask("gw") })).await.unwrap().into_inner();
        assert!(stream.next().await.unwrap().unwrap().ledger_grant.is_empty(), "nothing to grant before the first compile");

        let route = |gateway: &str, policy: &str| RouteConfig {
            host: format!("{policy}.llm"),
            gateway_namespace: "infra".into(),
            gateway_name: gateway.into(),
            ai_dialect: "anthropic".into(),
            ai_budget: Some(AiBudget { policy: policy.into(), ..Default::default() }),
            ..Default::default()
        };
        let plain = RouteConfig { host: "web".into(), gateway_namespace: "infra".into(), gateway_name: "gw".into(), ..Default::default() };
        let peer = ("infra".to_string(), "gw".to_string());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let granted = |slice: &CompiledConfig| ledger.verify_grant(&slice.ledger_grant, &peer, "controller", now).map(|g| (g.namespaces, g.hosts));
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let attached = vec![route("gw", "apps/daily"), route("gw", "infra/own"), route("other", "elsewhere/b"), plain.clone()];
        tx.send(CompiledConfig { version: 1, routes: attached, ..Default::default() }).unwrap();
        let slice = stream.next().await.unwrap().unwrap();
        assert_eq!(granted(&slice), Ok((s(&["apps"]), s(&["apps/daily.llm", "infra/own.llm"]))), "another Gateway's budgets and hosts, and non-AI hosts, are not granted");

        tx.send(CompiledConfig { version: 2, routes: vec![route("gw", "infra/own")], ..Default::default() }).unwrap();
        let slice = stream.next().await.unwrap().unwrap();
        assert_eq!(granted(&slice), Ok((vec![], s(&["infra/own.llm"]))), "detached: apps and its host are gone");
    }
}
