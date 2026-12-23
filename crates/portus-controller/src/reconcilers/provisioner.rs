//! Per-Gateway dataplane provisioning.
//!
//! Every accepted Gateway gets its own dataplane `Deployment`, a `Service`
//! exposing exactly its listener ports, a `PodDisruptionBudget`, a
//! `HorizontalPodAutoscaler` when its GatewayParameters ask for one and a
//! `Secret` in the Gateway's namespace with the CA bundle and the data
//! plane's own client certificate
//! (`dataplane_identity`), all owned by the Gateway (garbage-collected with it). The
//! Service's address is what the Gateway reports in `status.addresses`, so two
//! Gateways never share an
//! address and each dataplane only ever runs its own Gateway's config
//! (`compiler::scope_config`, selected by the `GATEWAY_NAMESPACE`/`GATEWAY_NAME`
//! environment the Deployment sets).
//!
//! The builders here are pure (spec in, object out) so they can be tested
//! without a cluster; `apply` performs the server-side-apply writes.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec, DeploymentStrategy, RollingUpdateDeployment};
use k8s_openapi::api::autoscaling::v2::{
    CrossVersionObjectReference, HorizontalPodAutoscaler, HorizontalPodAutoscalerSpec, MetricSpec, MetricTarget,
    ResourceMetricSource,
};
use k8s_openapi::api::core::v1::{
    Affinity, Capabilities, Container, ContainerPort, EmptyDirVolumeSource, EnvVar, HTTPGetAction, PodAffinityTerm, PodAntiAffinity,
    PodSecurityContext, PodSpec, PodTemplateSpec, Probe, ResourceRequirements, SeccompProfile, Secret, SecretVolumeSource,
    SecurityContext, Service, ServicePort, ServiceSpec, TopologySpreadConstraint, Volume, VolumeMount,
    WeightedPodAffinityTerm,
};
use k8s_openapi::api::policy::v1::{PodDisruptionBudget, PodDisruptionBudgetSpec};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta, OwnerReference};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::api::{Api, Patch, PatchParams};

use crate::gateway_types::{Gateway, GatewayAddress};
use crate::policy_types::GatewayParametersSpec;
use crate::status::with_write_timeout;

/// Field manager for every object the provisioner writes.
pub const FIELD_MANAGER: &str = "portus-gateway-provisioner";
/// Labels identifying the Gateway an object belongs to.
pub const LABEL_GATEWAY_NAME: &str = "gateway.portus.dev/name";
pub const LABEL_GATEWAY_NAMESPACE: &str = "gateway.portus.dev/namespace";
pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// Gateway API's standard label for generated infrastructure
/// (`GatewayNameLabelKey`); the conformance suite finds our objects by it.
pub const LABEL_GATEWAY_API_NAME: &str = "gateway.networking.k8s.io/gateway-name";
pub const LABEL_COMPONENT: &str = "app.kubernetes.io/component";

use portus_types::{DATAPLANE_HEALTH_PORT, DATAPLANE_METRICS_PORT, DATAPLANE_RESERVED_PORTS};

const HEALTH_PORT: i32 = DATAPLANE_HEALTH_PORT as i32;
const METRICS_PORT: i32 = DATAPLANE_METRICS_PORT as i32;

/// A listener on this port can't be served: the dataplane binds it itself.
pub(crate) fn is_reserved_port(port: u16) -> bool {
    DATAPLANE_RESERVED_PORTS.contains(&port)
}

/// Everything the provisioner needs to know that does not come from the
/// Gateway itself. Populated from the controller's environment (rendered by
/// the Helm chart) so a bare `GatewayClass` with no `parametersRef` works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataplaneTemplate {
    pub image: String,
    pub image_pull_policy: String,
    pub replicas: i32,
    /// Kubernetes Service type for the per-Gateway Service.
    pub service_type: String,
    /// Extra annotations for the per-Gateway Service (cloud LB settings).
    pub service_annotations: BTreeMap<String, String>,
    /// `host:port` of the controller's gRPC config stream.
    pub controller_addr: String,
    /// Namespace the controller runs in: where `grpc_tls_secret` lives.
    pub controller_namespace: String,
    /// Secret in `controller_namespace` with the CA bundle (`ca.crt`) and the
    /// signing CA's key (`ca.key`) that data plane certificates are issued
    /// from.
    pub grpc_tls_secret: String,
    /// How long a data plane certificate is valid; renewed with a third left.
    pub cert_validity: std::time::Duration,
    pub log_level: String,
    /// `LOG_FORMAT` for the pods: the controller's own, when set.
    pub log_format: Option<String>,
    /// Emit one access-log line per request (`PORTUS_ACCESS_LOG` on the pods).
    pub access_log: bool,
    /// MiB of request bodies a pod holds at once for scanning
    /// (`PORTUS_BODY_BUFFER_MIB`); None leaves the dataplane's default.
    pub body_buffer_mib: Option<u64>,
    /// Proxy worker threads per pod (`DATAPLANE_THREADS`). None lets the
    /// dataplane size itself from its cgroup CPU limit or the node's CPU count.
    pub threads: Option<usize>,
    /// `host:port` of the AI gateway ledger's gRPC ingest, when the AI
    /// gateway is enabled (`PORTUS_LEDGER_ADDR` on the pods).
    pub ledger_addr: Option<String>,
    /// OpenTelemetry tracing for the pods, when an OTLP endpoint is set.
    pub tracing: Option<TracingTemplate>,
    /// ServiceAccount for dataplane pods. Must exist in every Gateway's
    /// namespace, so it is normally unset (default SA, token automount off).
    pub service_account: Option<String>,
    pub cpu_request: String,
    pub memory_request: String,
    pub memory_limit: String,
    /// Seconds a pod keeps accepting after SIGTERM while unready, so load
    /// balancers stop sending first (`PORTUS_DATAPLANE_DRAIN_DELAY_SECONDS`).
    pub drain_delay_seconds: u64,
}

/// `PORTUS_DATAPLANE_DRAIN_DELAY_SECONDS`, or the default when it is unset or
/// not a whole number of seconds (the chart refuses such a value first).
fn drain_delay_from(raw: Option<&str>) -> u64 {
    let default = portus_types::drain::DELAY_SECONDS;
    match raw.map(|v| v.trim().parse::<u64>()) {
        None => default,
        Some(Ok(secs)) => secs,
        Some(Err(e)) => {
            log::error!("PORTUS_DATAPLANE_DRAIN_DELAY_SECONDS={raw:?} is not a whole number of seconds ({e}); using {default}");
            default
        }
    }
}

/// Where the dataplane pods export spans and how they sample, passed to them
/// as the standard `OTEL_*` variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracingTemplate {
    /// OTLP/gRPC endpoint (`OTEL_EXPORTER_OTLP_ENDPOINT`).
    pub endpoint: String,
    /// `OTEL_TRACES_SAMPLER`; None leaves the SDK default (`parentbased_always_on`).
    pub sampler: Option<String>,
    /// `OTEL_TRACES_SAMPLER_ARG`, the ratio for the `traceidratio` samplers.
    pub sampler_arg: Option<String>,
}

impl DataplaneTemplate {
    /// Read the template from `PORTUS_DATAPLANE_*` / `PORTUS_*` environment
    /// variables. Missing variables fall back to the chart defaults; a
    /// missing gRPC TLS Secret name or a bad certificate validity is an error.
    pub fn from_env() -> Result<Self, String> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let kv_list = |k: &str| -> BTreeMap<String, String> {
            var(k)
                .map(|v| {
                    v.split(',')
                        .filter_map(|pair| {
                            let (a, b) = pair.split_once('=')?;
                            Some((a.trim().to_string(), b.trim().to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(Self {
            image: var("PORTUS_DATAPLANE_IMAGE").unwrap_or_else(|| "portus-gateway-dataplane:latest".into()),
            image_pull_policy: var("PORTUS_DATAPLANE_PULL_POLICY").unwrap_or_else(|| "IfNotPresent".into()),
            replicas: var("PORTUS_DATAPLANE_REPLICAS")
                .and_then(|v| v.parse().ok())
                .filter(|r: &i32| *r >= 1)
                .unwrap_or(2),
            service_type: var("PORTUS_DATAPLANE_SERVICE_TYPE").unwrap_or_else(|| "LoadBalancer".into()),
            service_annotations: kv_list("PORTUS_DATAPLANE_SERVICE_ANNOTATIONS"),
            controller_addr: var("PORTUS_CONTROLLER_ADDR").unwrap_or_else(|| "portus-controller:50051".into()),
            controller_namespace: var("PORTUS_NAMESPACE").unwrap_or_else(|| "portus".into()),
            grpc_tls_secret: var("PORTUS_GRPC_TLS_SECRET")
                .ok_or("PORTUS_GRPC_TLS_SECRET is not set: name the Secret with the gRPC CA (the Helm chart sets it)")?,
            cert_validity: cert_validity(var("PORTUS_DATAPLANE_CERT_VALIDITY_SECONDS").as_deref())?,
            log_level: var("PORTUS_DATAPLANE_LOG_LEVEL").unwrap_or_else(|| "info".into()),
            log_format: var("LOG_FORMAT"),
            access_log: var("PORTUS_DATAPLANE_ACCESS_LOG").is_some_and(|v| parse_bool(&v)),
            body_buffer_mib: var("PORTUS_DATAPLANE_BODY_BUFFER_MIB").and_then(|v| v.trim().parse().ok()).filter(|n: &u64| *n > 0),
            threads: var("PORTUS_DATAPLANE_THREADS").and_then(|v| v.trim().parse().ok()).filter(|n: &usize| *n > 0),
            ledger_addr: var("PORTUS_DATAPLANE_LEDGER_ADDR"),
            tracing: var("PORTUS_DATAPLANE_OTLP_ENDPOINT").map(|endpoint| TracingTemplate {
                endpoint,
                sampler: var("PORTUS_DATAPLANE_TRACES_SAMPLER"),
                sampler_arg: var("PORTUS_DATAPLANE_TRACES_SAMPLER_ARG"),
            }),
            service_account: var("PORTUS_DATAPLANE_SERVICE_ACCOUNT"),
            cpu_request: var("PORTUS_DATAPLANE_CPU_REQUEST").unwrap_or_else(|| "250m".into()),
            memory_request: var("PORTUS_DATAPLANE_MEMORY_REQUEST").unwrap_or_else(|| "256Mi".into()),
            memory_limit: var("PORTUS_DATAPLANE_MEMORY_LIMIT").unwrap_or_else(|| "512Mi".into()),
            drain_delay_seconds: drain_delay_from(var("PORTUS_DATAPLANE_DRAIN_DELAY_SECONDS").as_deref()),
        })
    }

    /// Whether the Secret `namespace/name` is the CA every Gateway's data plane
    /// certificate comes from; a change to it re-provisions them all.
    pub fn is_grpc_tls_source(&self, namespace: &str, name: &str) -> bool {
        self.grpc_tls_secret == name && self.controller_namespace == namespace
    }
}

/// A certificate is renewed with a third of its validity left, and a renewed
/// one reaches the pod in up to ~70 s (kubelet's Secret sync plus the 10 s
/// reload). Ten minutes leaves 200 s for that.
const MIN_CERT_VALIDITY_SECS: u64 = 600;
const DEFAULT_CERT_VALIDITY_SECS: u64 = 86_400;

/// `PORTUS_DATAPLANE_CERT_VALIDITY_SECONDS`: unset is one day; anything that
/// is not a whole number of seconds of at least ten minutes is an error.
fn cert_validity(raw: Option<&str>) -> Result<std::time::Duration, String> {
    let Some(raw) = raw else { return Ok(std::time::Duration::from_secs(DEFAULT_CERT_VALIDITY_SECS)) };
    match raw.trim().parse::<u64>() {
        Ok(secs) if secs >= MIN_CERT_VALIDITY_SECS => Ok(std::time::Duration::from_secs(secs)),
        _ => Err(format!(
            "PORTUS_DATAPLANE_CERT_VALIDITY_SECONDS={raw:?}: give a whole number of seconds, at least {MIN_CERT_VALIDITY_SECS} (grpcTls.dataplaneCertValiditySeconds)"
        )),
    }
}

/// Why a Gateway could not be provisioned.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    #[error("{0}")]
    Kube(#[from] kube::Error),
    #[error("{0}")]
    Identity(#[from] crate::dataplane_identity::IdentityError),
}

/// The Gateway's own TLS Secret: `data` from
/// `dataplane_identity::Issuer::secret_data` (CA bundle, the data plane's
/// client certificate and key), next to the Deployment that mounts it.
pub fn desired_identity_secret(gw: &GatewayRef, data: BTreeMap<String, k8s_openapi::ByteString>) -> Secret {
    Secret {
        metadata: metadata(gw, BTreeMap::new()),
        type_: Some("kubernetes.io/tls".into()),
        data: Some(data),
        ..Default::default()
    }
}

/// Transport of a listener port on the Service and the pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum L4Protocol {
    Tcp,
    Udp,
}

impl L4Protocol {
    /// Kubernetes `protocol` value.
    pub fn as_str(self) -> &'static str {
        match self {
            L4Protocol::Tcp => "TCP",
            L4Protocol::Udp => "UDP",
        }
    }

    /// From a Gateway listener protocol: UDP listeners are UDP, everything
    /// else (HTTP, HTTPS, TLS, TCP) is a TCP port.
    pub fn of_listener(protocol: &str) -> Self {
        if protocol == "UDP" { L4Protocol::Udp } else { L4Protocol::Tcp }
    }
}

/// One port a Gateway listens on. The same number may appear once per
/// transport (a UDP and a TCP listener on 5300 are two Service ports).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListenerPort {
    pub port: u16,
    pub protocol: L4Protocol,
}

/// The Gateway facts the builders need.
#[derive(Debug, Clone, PartialEq)]
pub struct GatewayRef {
    pub namespace: String,
    pub name: String,
    pub uid: String,
    /// Listener ports (Gateway listeners plus attached ListenerSets).
    pub ports: Vec<ListenerPort>,
    /// `spec.infrastructure.labels` / `annotations` to propagate.
    pub infra_labels: BTreeMap<String, String>,
    pub infra_annotations: BTreeMap<String, String>,
    /// Effective GatewayParameters (Gateway over GatewayClass); a field left
    /// out takes the chart's value from the template.
    pub params: GatewayParametersSpec,
    /// The static IPAddress in the Gateway's `spec.addresses`, if any.
    pub load_balancer_ip: Option<String>,
}

/// Name of the generated objects for a Gateway: `portus-<name>-<uid prefix>`.
///
/// The UID suffix makes a deleted-and-recreated Gateway get fresh object
/// names. Without it the new Service reuses the old name while the previous
/// Endpoints/EndpointSlice objects are still being garbage-collected, and the
/// endpoints controller stalls on `endpoints "..." already exists` - seen as
/// `connection refused` to the new ClusterIP under the conformance suite's
/// rapid delete/recreate cycles. Bounded to a DNS label (63 chars).
pub fn object_name(gateway_name: &str, uid: &str) -> String {
    let suffix: String = uid.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    let suffix = if suffix.is_empty() { "nouid".to_string() } else { suffix.to_ascii_lowercase() };
    let max_base = 63 - suffix.len() - 1;
    let mut base = format!("portus-{gateway_name}");
    if base.len() > max_base {
        base.truncate(max_base);
    }
    format!("{}-{}", base.trim_end_matches('-'), suffix)
}

fn owner_reference(gw: &GatewayRef) -> OwnerReference {
    OwnerReference {
        api_version: "gateway.networking.k8s.io/v1".into(),
        kind: "Gateway".into(),
        name: gw.name.clone(),
        uid: gw.uid.clone(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    }
}

/// A Gateway name as a label value. Names up to 63 characters (every name a
/// label could hold before) are used verbatim, so the selectors of existing
/// Deployments never change; a longer name (up to 253) keeps its first 54
/// characters and gets 8 hex characters of its SHA-256, which keeps it unique.
pub fn gateway_label_value(name: &str) -> String {
    use sha2::{Digest, Sha256};
    const MAX: usize = 63;
    if name.len() <= MAX {
        return name.to_string();
    }
    let digest = Sha256::digest(name.as_bytes());
    let hash: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    let keep = name.get(..MAX - hash.len() - 1).unwrap_or(name);
    format!("{}-{hash}", keep.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()))
}

/// The Gateway (namespace, name) a labelled generated object belongs to, among
/// `gateways` (namespace, name). Matched through `gateway_label_value`, since a
/// long name is not recoverable from its label.
pub fn gateway_for_labels<'a>(
    labels: &BTreeMap<String, String>,
    mut gateways: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<(String, String)> {
    let value = labels.get(LABEL_GATEWAY_NAME)?;
    let namespace = labels.get(LABEL_GATEWAY_NAMESPACE)?;
    gateways
        .find(|(ns, name)| ns == namespace && gateway_label_value(name) == *value)
        .map(|(ns, name)| (ns.to_string(), name.to_string()))
}

/// Labels on every generated object. `infra_labels` first so the Gateway
/// cannot override the identity labels.
pub fn common_labels(gw: &GatewayRef) -> BTreeMap<String, String> {
    let mut labels = gw.infra_labels.clone();
    labels.insert(LABEL_MANAGED_BY.into(), "portus-gateway".into());
    labels.insert(LABEL_COMPONENT.into(), "dataplane".into());
    labels.insert(LABEL_GATEWAY_NAME.into(), gateway_label_value(&gw.name));
    labels.insert(LABEL_GATEWAY_NAMESPACE.into(), gw.namespace.clone());
    labels.insert(LABEL_GATEWAY_API_NAME.into(), gateway_label_value(&gw.name));
    labels
}

/// The pod selector: the dedicated dataplane pods of this Gateway.
pub fn pod_selector(gw: &GatewayRef) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_MANAGED_BY.to_string(), "portus-gateway".to_string()),
        (LABEL_COMPONENT.to_string(), "dataplane".to_string()),
        (LABEL_GATEWAY_NAME.to_string(), gateway_label_value(&gw.name)),
        (LABEL_GATEWAY_NAMESPACE.to_string(), gw.namespace.clone()),
    ])
}

fn metadata(gw: &GatewayRef, annotations: BTreeMap<String, String>) -> ObjectMeta {
    ObjectMeta {
        name: Some(object_name(&gw.name, &gw.uid)),
        namespace: Some(gw.namespace.clone()),
        labels: Some(common_labels(gw)),
        annotations: if annotations.is_empty() { None } else { Some(annotations) },
        owner_references: Some(vec![owner_reference(gw)]),
        ..Default::default()
    }
}

/// Sorted, de-duplicated listener ports; health/metrics are never exposed.
fn service_ports(gw: &GatewayRef) -> Vec<ListenerPort> {
    let mut ports: Vec<ListenerPort> = gw
        .ports
        .iter()
        .copied()
        .filter(|p| p.port != 0 && !is_reserved_port(p.port))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Service/container port name: `tcp-80`, `udp-5300`.
fn port_name(p: ListenerPort) -> String {
    format!("{}-{}", p.protocol.as_str().to_ascii_lowercase(), p.port)
}

/// The per-Gateway Service: one port per listener port, selecting the
/// Gateway's dataplane pods.
pub fn desired_service(gw: &GatewayRef, tpl: &DataplaneTemplate) -> Service {
    let (mut annotations, _) = gateway_service_annotations(&gw.infra_annotations, &gw.params);
    annotations.extend(service_annotations(gw, tpl));
    let ports = service_ports(gw)
        .into_iter()
        .map(|p| ServicePort {
            name: Some(port_name(p)),
            port: i32::from(p.port),
            target_port: Some(IntOrString::Int(i32::from(p.port))),
            protocol: Some(p.protocol.as_str().into()),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    Service {
        metadata: metadata(gw, annotations),
        spec: Some(ServiceSpec {
            selector: Some(pod_selector(gw)),
            // A Service with no ports is invalid; a Gateway with no accepted
            // listeners still gets an address via a placeholder port so status
            // can be reported. Nothing listens on it.
            ports: Some(if ports.is_empty() {
                vec![ServicePort {
                    name: Some("placeholder".into()),
                    port: 65535,
                    target_port: Some(IntOrString::Int(65535)),
                    protocol: Some("TCP".into()),
                    ..Default::default()
                }]
            } else {
                ports
            }),
            ..service_exposure(gw, tpl)
        }),
        status: None,
    }
}

/// The Service settings GatewayParameters may override: type, load balancer
/// class and IP, external traffic policy.
fn service_exposure(gw: &GatewayRef, tpl: &DataplaneTemplate) -> ServiceSpec {
    let p = gw.params.service.clone().unwrap_or_default();
    ServiceSpec {
        type_: Some(p.type_.unwrap_or_else(|| tpl.service_type.clone())),
        load_balancer_class: p.load_balancer_class,
        external_traffic_policy: p.external_traffic_policy,
        load_balancer_ip: gw.load_balancer_ip.clone(),
        ..Default::default()
    }
}

/// Annotation prefixes that steer a load balancer or the address a Service
/// gets (MetalLB, cloud LBs, external-dns, kube-vip, Cilium LB IPAM).
const EXPOSURE_ANNOTATION_PREFIXES: &[&str] = &[
    "service.beta.kubernetes.io/",
    "service.kubernetes.io/",
    "metallb.universe.tf/",
    "external-dns.alpha.kubernetes.io/",
    "cloud.google.com/",
    "networking.gke.io/",
    "kube-vip.io/",
    "lbipam.cilium.io/",
    "io.cilium/",
];

/// The Gateway's `infrastructure.annotations` its Service carries, and the
/// keys held back: exposure keys need the class parameters'
/// `allowGatewayExposureAnnotations`, since they would let a Gateway owner
/// pick its load balancer or address.
pub fn gateway_service_annotations(
    infra: &BTreeMap<String, String>,
    params: &GatewayParametersSpec,
) -> (BTreeMap<String, String>, Vec<String>) {
    if params.allow_gateway_exposure_annotations == Some(true) {
        return (infra.clone(), Vec::new());
    }
    let (dropped, kept): (BTreeMap<_, _>, BTreeMap<_, _>) = infra
        .clone()
        .into_iter()
        .partition(|(k, _)| EXPOSURE_ANNOTATION_PREFIXES.iter().any(|p| k.starts_with(p)));
    (kept, dropped.into_keys().collect())
}

/// GatewayParameters annotations with the chart's laid over them: the
/// chart's (an internal load balancer scheme, say) cannot be dropped.
fn service_annotations(gw: &GatewayRef, tpl: &DataplaneTemplate) -> BTreeMap<String, String> {
    let mut annotations = gw.params.service.as_ref().and_then(|s| s.annotations.clone()).unwrap_or_default();
    annotations.extend(tpl.service_annotations.clone());
    annotations
}

/// Fixed replicas for the Deployment; None when an HPA owns the count (both
/// writing `replicas` would fight).
fn deployment_replicas(gw: &GatewayRef, tpl: &DataplaneTemplate) -> Option<i32> {
    match (&gw.params.autoscaling, gw.params.replicas) {
        (Some(_), _) => None,
        (None, replicas) => Some(replicas.unwrap_or(tpl.replicas)),
    }
}

/// The fewest pods the Gateway runs with: the HPA's floor or the fixed count.
fn min_replicas(gw: &GatewayRef, tpl: &DataplaneTemplate) -> i32 {
    gw.params.autoscaling.as_ref().map_or_else(|| deployment_replicas(gw, tpl).unwrap_or(1), |a| a.min_replicas)
}

/// GatewayParameters' resources replace the chart's requests and limits.
fn container_resources(gw: &GatewayRef, tpl: &DataplaneTemplate) -> ResourceRequirements {
    gw.params.resources.clone().unwrap_or_else(|| ResourceRequirements {
        requests: Some(BTreeMap::from([
            ("cpu".to_string(), Quantity(tpl.cpu_request.clone())),
            ("memory".to_string(), Quantity(tpl.memory_request.clone())),
        ])),
        limits: Some(BTreeMap::from([("memory".to_string(), Quantity(tpl.memory_limit.clone()))])),
        ..Default::default()
    })
}

/// The HPA for a Gateway whose parameters ask for autoscaling.
pub fn desired_hpa(gw: &GatewayRef) -> Option<HorizontalPodAutoscaler> {
    let a = gw.params.autoscaling.as_ref()?;
    Some(HorizontalPodAutoscaler {
        metadata: metadata(gw, BTreeMap::new()),
        spec: HorizontalPodAutoscalerSpec {
            scale_target_ref: CrossVersionObjectReference {
                api_version: Some("apps/v1".into()),
                kind: "Deployment".into(),
                name: object_name(&gw.name, &gw.uid),
            },
            min_replicas: Some(a.min_replicas),
            max_replicas: a.max_replicas,
            metrics: Some(vec![MetricSpec {
                type_: "Resource".into(),
                resource: Some(ResourceMetricSource {
                    name: "cpu".into(),
                    target: MetricTarget {
                        type_: "Utilization".into(),
                        average_utilization: Some(a.target_cpu_utilization_percentage),
                        ..Default::default()
                    },
                }),
                ..Default::default()
            }]),
            ..Default::default()
        },
        status: None,
    })
}

/// Kubernetes-style boolean from the chart (`"true"`, `"1"`, `"yes"`, `"on"`).
pub fn parse_bool(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on")
}

fn env(name: &str, value: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        value: Some(value.into()),
        value_from: None,
    }
}

fn http_probe(path: &str, initial: i32, period: i32) -> Probe {
    Probe {
        http_get: Some(HTTPGetAction {
            path: Some(path.into()),
            port: IntOrString::Int(HEALTH_PORT),
            ..Default::default()
        }),
        initial_delay_seconds: Some(initial),
        period_seconds: Some(period),
        timeout_seconds: Some(1),
        ..Default::default()
    }
}

/// Where a dataplane keeps its last applied config (a memory-backed emptyDir).
const CONFIG_CACHE_DIR: &str = "/var/cache/portus";

/// The dedicated dataplane Deployment for a Gateway.
pub fn desired_deployment(gw: &GatewayRef, tpl: &DataplaneTemplate) -> Deployment {
    let selector = pod_selector(gw);
    let mut pod_labels = common_labels(gw);
    pod_labels.extend(selector.clone());

    // The dataplane refuses to start with a drain that does not fit the
    // grace period it is told, which is the pod's own.
    let grace = portus_types::drain::termination_grace_seconds(tpl.drain_delay_seconds);
    let mut envs = vec![
        env("RUST_LOG", &tpl.log_level),
        env("PORTUS_ACCESS_LOG", if tpl.access_log { "true" } else { "false" }),
        env("CONTROLLER_ADDR", &tpl.controller_addr),
        env("GATEWAY_NAMESPACE", &gw.namespace),
        env("GATEWAY_NAME", &gw.name),
        env("PORTUS_DRAIN_DELAY_SECONDS", &tpl.drain_delay_seconds.to_string()),
        env("PORTUS_TERMINATION_GRACE_SECONDS", &grace.to_string()),
    ];
    if let Some(format) = &tpl.log_format {
        envs.push(env("LOG_FORMAT", format));
    }
    if let Some(threads) = tpl.threads {
        envs.push(env("DATAPLANE_THREADS", &threads.to_string()));
    }
    if let Some(mib) = tpl.body_buffer_mib {
        envs.push(env("PORTUS_BODY_BUFFER_MIB", &mib.to_string()));
    }
    if let Some(ledger) = &tpl.ledger_addr {
        envs.push(env("PORTUS_LEDGER_ADDR", ledger));
    }
    if let Some(tracing) = &tpl.tracing {
        envs.push(env("OTEL_EXPORTER_OTLP_ENDPOINT", &tracing.endpoint));
        envs.push(env("OTEL_SERVICE_NAME", "portus-dataplane"));
        envs.push(env(
            "OTEL_RESOURCE_ATTRIBUTES",
            &format!("k8s.namespace.name={},gateway.name={}", gw.namespace, gw.name),
        ));
        if let Some(sampler) = &tracing.sampler {
            envs.push(env("OTEL_TRACES_SAMPLER", sampler));
        }
        if let Some(arg) = &tracing.sampler_arg {
            envs.push(env("OTEL_TRACES_SAMPLER_ARG", arg));
        }
    }
    let mut volumes = Vec::new();
    let mut mounts = Vec::new();
    envs.push(env("GRPC_TLS_CA", "/etc/grpc-tls/ca.crt"));
    envs.push(env("GRPC_TLS_CERT", "/etc/grpc-tls/tls.crt"));
    envs.push(env("GRPC_TLS_KEY", "/etc/grpc-tls/tls.key"));
    // The Gateway-owned copy `apply` writes next to the Deployment.
    volumes.push(Volume {
        name: "grpc-tls".into(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(object_name(&gw.name, &gw.uid)),
            ..Default::default()
        }),
        ..Default::default()
    });
    mounts.push(VolumeMount {
        name: "grpc-tls".into(),
        mount_path: "/etc/grpc-tls".into(),
        read_only: Some(true),
        ..Default::default()
    });
    // The last applied config, so a container restarted while the controller
    // is unreachable serves it instead of crash-looping. Memory-backed: it
    // carries TLS private keys and must not reach the node's disk.
    envs.push(env("PORTUS_CONFIG_CACHE", &format!("{CONFIG_CACHE_DIR}/config.pb")));
    volumes.push(Volume {
        name: "config-cache".into(),
        empty_dir: Some(EmptyDirVolumeSource {
            medium: Some("Memory".into()),
            // The file and its replacement while one is renamed over the other.
            size_limit: Some(Quantity(format!("{}Mi", 2 * portus_types::CONFIG_CACHE_MAX_BYTES / (1 << 20) + 4))),
            ..Default::default()
        }),
        ..Default::default()
    });
    mounts.push(VolumeMount {
        name: "config-cache".into(),
        mount_path: CONFIG_CACHE_DIR.into(),
        ..Default::default()
    });

    let mut container_ports: Vec<ContainerPort> = service_ports(gw)
        .into_iter()
        .map(|p| ContainerPort {
            name: Some(port_name(p)),
            container_port: i32::from(p.port),
            protocol: Some(p.protocol.as_str().into()),
            ..Default::default()
        })
        .collect();
    container_ports.push(ContainerPort {
        name: Some("health".into()),
        container_port: HEALTH_PORT,
        protocol: Some("TCP".into()),
        ..Default::default()
    });
    container_ports.push(ContainerPort {
        name: Some("metrics".into()),
        container_port: METRICS_PORT,
        protocol: Some("TCP".into()),
        ..Default::default()
    });

    let container = Container {
        name: "dataplane".into(),
        image: Some(tpl.image.clone()),
        image_pull_policy: Some(tpl.image_pull_policy.clone()),
        ports: Some(container_ports),
        env: Some(envs),
        volume_mounts: Some(mounts),
        // Poll readiness once a second from one second in. A dataplane serves
        // traffic within ~1 s of its first config, and the conformance suite
        // gates every test on *all* pods in the Gateway's namespace being
        // Ready, so a slow probe on one Gateway's pod stalls every other test
        // in that namespace. Fast probes also shorten rollouts in production.
        readiness_probe: Some(http_probe("/readyz", 1, 1)),
        liveness_probe: Some(http_probe("/healthz", 10, 10)),
        resources: Some(container_resources(gw, tpl)),
        security_context: Some(SecurityContext {
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(true),
            capabilities: Some(Capabilities {
                drop: Some(vec!["ALL".into()]),
                // Binding 80/443 as UID 1000 needs the capability on kernels
                // without unprivileged-port sysctls.
                add: Some(vec!["NET_BIND_SERVICE".into()]),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };

    // Preferred, never required: a Gateway with more replicas than nodes or
    // zones still schedules every pod.
    let (affinity, topology_spread_constraints) = if tpl.replicas >= 2 {
        let pods = Some(LabelSelector { match_labels: Some(selector.clone()), ..Default::default() });
        let affinity = Affinity {
            pod_anti_affinity: Some(PodAntiAffinity {
                preferred_during_scheduling_ignored_during_execution: Some(vec![WeightedPodAffinityTerm {
                    weight: 100,
                    pod_affinity_term: PodAffinityTerm {
                        topology_key: "kubernetes.io/hostname".into(),
                        label_selector: pods.clone(),
                        ..Default::default()
                    },
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spread = TopologySpreadConstraint {
            max_skew: 1,
            topology_key: "topology.kubernetes.io/zone".into(),
            when_unsatisfiable: "ScheduleAnyway".into(),
            label_selector: pods,
            ..Default::default()
        };
        (Some(affinity), Some(vec![spread]))
    } else {
        (None, None)
    };

    let mut pod_annotations = gw.infra_annotations.clone();
    pod_annotations.insert("prometheus.io/scrape".into(), "true".into());
    pod_annotations.insert("prometheus.io/port".into(), METRICS_PORT.to_string());

    Deployment {
        metadata: metadata(gw, gw.infra_annotations.clone()),
        spec: DeploymentSpec {
            replicas: deployment_replicas(gw, tpl),
            selector: LabelSelector {
                match_labels: Some(selector),
                ..Default::default()
            },
            strategy: Some(DeploymentStrategy {
                type_: Some("RollingUpdate".into()),
                rolling_update: Some(RollingUpdateDeployment {
                    max_surge: Some(IntOrString::Int(1)),
                    max_unavailable: Some(IntOrString::Int(0)),
                }),
            }),
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(pod_labels),
                    annotations: Some(pod_annotations),
                    ..Default::default()
                }),
                spec: Some(PodSpec {
                    termination_grace_period_seconds: Some(i64::try_from(grace).unwrap_or(i64::MAX)),
                    affinity,
                    topology_spread_constraints,
                    service_account_name: tpl.service_account.clone(),
                    automount_service_account_token: Some(false),
                    // Meets Pod Security "restricted", so a Gateway may live in
                    // a namespace that enforces it.
                    security_context: Some(PodSecurityContext {
                        run_as_non_root: Some(true),
                        run_as_user: Some(1000),
                        fs_group: Some(1000),
                        seccomp_profile: Some(SeccompProfile { type_: "RuntimeDefault".into(), ..Default::default() }),
                        ..Default::default()
                    }),
                    containers: vec![container],
                    volumes: Some(volumes),
                    node_selector: gw.params.node_selector.clone(),
                    tolerations: gw.params.tolerations.clone(),
                    ..Default::default()
                }),
            },
            ..Default::default()
        },
        status: None,
    }
}

/// Keep at least one dataplane pod up during voluntary disruption.
pub fn desired_pdb(gw: &GatewayRef, tpl: &DataplaneTemplate) -> PodDisruptionBudget {
    PodDisruptionBudget {
        metadata: metadata(gw, BTreeMap::new()),
        spec: Some(PodDisruptionBudgetSpec {
            min_available: Some(IntOrString::Int(if min_replicas(gw, tpl) > 1 { 1 } else { 0 })),
            selector: Some(LabelSelector {
                match_labels: Some(pod_selector(gw)),
                ..Default::default()
            }),
            ..Default::default()
        }),
        status: None,
    }
}

/// Addresses to report for a Gateway from its Service: LoadBalancer ingress
/// entries when present, otherwise the ClusterIP. Empty while neither exists.
pub fn addresses_from_service(svc: &Service) -> Vec<GatewayAddress> {
    let mut out = Vec::new();
    if let Some(ingress) = svc
        .status
        .as_ref()
        .and_then(|s| s.load_balancer.as_ref())
        .and_then(|lb| lb.ingress.as_ref())
    {
        for entry in ingress {
            if let Some(ip) = entry.ip.as_deref().filter(|s| !s.is_empty()) {
                out.push(GatewayAddress { type_: Some("IPAddress".into()), value: ip.to_string() });
            } else if let Some(host) = entry.hostname.as_deref().filter(|s| !s.is_empty()) {
                out.push(GatewayAddress { type_: Some("Hostname".into()), value: host.to_string() });
            }
        }
    }
    if out.is_empty()
        && let Some(ip) = svc
            .spec
            .as_ref()
            .and_then(|s| s.cluster_ip.as_deref())
            .filter(|ip| !ip.is_empty() && *ip != "None")
    {
        out.push(GatewayAddress { type_: Some("IPAddress".into()), value: ip.to_string() });
    }
    out
}

/// Whether the Service is still waiting for a LoadBalancer address.
/// True once the store has seen at least one ready endpoint for `svc` (from
/// its EndpointSlices). Until then the Service's ClusterIP is not yet a usable
/// address: kube-proxy programs a new Service asynchronously, and a client
/// whose first SYN arrives before that pins a conntrack entry that is never
/// DNAT'd, so its connect blackholes for its whole timeout. The conformance
/// suite dials the instant `status.addresses` appears, which is how this
/// showed up as 30 s TCP/TLS connect hangs on freshly created Gateways.
pub fn service_has_ready_endpoints(store: &crate::store::ConfigStore, svc: &Service) -> bool {
    let (Some(ns), Some(name)) = (svc.metadata.namespace.as_deref(), svc.metadata.name.as_deref()) else {
        return false;
    };
    store
        .services.endpoints
        .iter()
        .any(|e| e.key().namespace == ns && e.key().name == name && !e.value().is_empty())
}

/// The ClusterIP and first TCP port a reachability probe should target, or
/// None when there is nothing to connect to: no usable ClusterIP (headless,
/// not yet allocated) or only UDP ports, which cannot be probed by connecting.
pub fn probe_target(svc: &Service) -> Option<std::net::SocketAddr> {
    let spec = svc.spec.as_ref()?;
    let ip = spec.cluster_ip.as_deref().filter(|ip| !ip.is_empty() && *ip != "None")?;
    let ip: std::net::IpAddr = ip.parse().ok()?;
    let port = spec
        .ports
        .as_ref()?
        .iter()
        .find(|p| p.protocol.as_deref().unwrap_or("TCP") == "TCP")?
        .port;
    let port = u16::try_from(port).ok().filter(|p| *p > 0)?;
    Some(std::net::SocketAddr::new(ip, port))
}

/// True once a TCP connection to `addr` succeeds within `timeout`.
///
/// A ready endpoint in the API is not the same as a routable Service: kube-proxy
/// programs the ClusterIP asynchronously, and a client whose first SYN arrives
/// before that pins a conntrack entry that is never DNAT'd, so its connect hangs
/// for its whole timeout. Connecting from the controller before publishing the
/// address is the only signal that covers the dataplane, the endpoints *and*
/// the node's packet path. Refused (REJECT rule, endpoint gone) and timeouts
/// (blackhole) both count as unreachable.
pub async fn tcp_reachable(addr: std::net::SocketAddr, timeout: std::time::Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

/// True when `status.addresses` must be rewritten: a different set of
/// (type, value) pairs than the Gateway currently reports.
pub fn addresses_changed(current: &[GatewayAddress], desired: &[(String, String)]) -> bool {
    if current.len() != desired.len() {
        return true;
    }
    let mut cur: Vec<(String, String)> = current
        .iter()
        .map(|a| (a.type_.clone().unwrap_or_else(|| "IPAddress".into()), a.value.clone()))
        .collect();
    let mut want: Vec<(String, String)> = desired.to_vec();
    cur.sort();
    want.sort();
    cur != want
}

pub fn load_balancer_pending(svc: &Service) -> bool {
    let is_lb = svc
        .spec
        .as_ref()
        .and_then(|s| s.type_.as_deref())
        .is_some_and(|t| t == "LoadBalancer");
    is_lb
        && svc
            .status
            .as_ref()
            .and_then(|s| s.load_balancer.as_ref())
            .and_then(|lb| lb.ingress.as_ref())
            .is_none_or(|i| i.is_empty())
}

/// Server-side-apply the generated objects for a Gateway and return the
/// Service as the API server now has it (for address reporting). The TLS
/// Secret is written before the Deployment so the pods never start against a
/// missing volume. With `create: false`, a Gateway with no data plane
/// Deployment yet is left without one (`Ok(None)`).
pub async fn apply(client: &kube::Client, gw: &GatewayRef, tpl: &DataplaneTemplate, create: bool) -> Result<Option<Service>, ProvisionError> {
    let pp = PatchParams::apply(FIELD_MANAGER).force();
    let ns = gw.namespace.as_str();
    let name = object_name(&gw.name, &gw.uid);
    let deployments: Api<Deployment> = Api::namespaced(client.clone(), ns);
    let live = with_write_timeout("dataplane Deployment get", deployments.get_opt(&name)).await?;
    if live.is_none() && !create {
        return Ok(None);
    }

    let source: Api<Secret> = Api::namespaced(client.clone(), &tpl.controller_namespace);
    let source = with_write_timeout("gRPC TLS Secret get", source.get(&tpl.grpc_tls_secret)).await?;
    let issuer = crate::dataplane_identity::Issuer::from_source(&source, tpl.cert_validity)?;
    let secrets: Api<Secret> = Api::namespaced(client.clone(), ns);
    let existing = with_write_timeout("data plane TLS Secret get", secrets.get_opt(&name)).await?;
    let data = issuer.secret_data(&gw.namespace, &gw.name, existing.as_ref().and_then(|s| s.data.as_ref()), std::time::SystemTime::now())?;
    with_write_timeout("data plane TLS Secret apply", secrets.patch(&name, &pp, &Patch::Apply(desired_identity_secret(gw, data)))).await?;

    let handover = replica_handover(live.as_ref(), gw.params.autoscaling.is_some());
    if let ReplicaHandover::KeepLive(replicas) = handover {
        let keep = serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": name, "namespace": ns},
            "spec": {"replicas": replicas},
        });
        let pp = PatchParams::apply(HANDOVER_FIELD_MANAGER).force();
        with_write_timeout("dataplane replica handover", deployments.patch(&name, &pp, &Patch::Apply(keep))).await?;
    }
    with_write_timeout(
        "dataplane Deployment apply",
        deployments.patch(&name, &pp, &Patch::Apply(deployment_to_apply(gw, tpl, live.as_ref()))),
    )
    .await?;
    let pdbs: Api<PodDisruptionBudget> = Api::namespaced(client.clone(), ns);
    with_write_timeout("dataplane PDB apply", pdbs.patch(&name, &pp, &Patch::Apply(desired_pdb(gw, tpl)))).await?;
    apply_hpa(client, gw, &pp, handover == ReplicaHandover::DeleteHpa).await?;

    let services: Api<Service> = Api::namespaced(client.clone(), ns);
    Ok(Some(
        with_write_timeout("Gateway Service apply", services.patch(&name, &pp, &Patch::Apply(desired_service(gw, tpl)))).await?,
    ))
}

/// The Deployment to apply. Created for an autoscaled Gateway, it starts at
/// the HPA's floor instead of the API default of 1; the next apply hands the
/// count over to the HPA ([`replica_handover`]).
fn deployment_to_apply(gw: &GatewayRef, tpl: &DataplaneTemplate, live: Option<&Deployment>) -> Deployment {
    let mut dep = desired_deployment(gw, tpl);
    if live.is_none()
        && let Some(a) = &gw.params.autoscaling
    {
        dep.spec.replicas = Some(a.min_replicas);
    }
    dep
}

/// Field manager that holds the live replica count while an HPA takes it
/// over: dropping `replicas` from the provisioner's apply would otherwise
/// reset the Deployment to 1 before the HPA acts.
const HANDOVER_FIELD_MANAGER: &str = "portus-gateway-replica-handover";

/// What switching between fixed replicas and autoscaling needs, read from
/// who owns the live Deployment's `spec.replicas`.
#[derive(Debug, PartialEq, Eq)]
enum ReplicaHandover {
    None,
    /// Fixed → autoscaling: pin this count under the handover manager first.
    KeepLive(i32),
    /// Autoscaling → fixed: the HPA goes.
    DeleteHpa,
}

fn replica_handover(live: Option<&Deployment>, autoscaling: bool) -> ReplicaHandover {
    let Some(live) = live else { return ReplicaHandover::None };
    let provisioner_owns_replicas = live.metadata.managed_fields.iter().flatten().any(|f| {
        f.manager.as_deref() == Some(FIELD_MANAGER)
            && f.fields_v1.as_ref().is_some_and(|v| v.0.pointer("/f:spec/f:replicas").is_some())
    });
    match (autoscaling, provisioner_owns_replicas) {
        (true, true) => live.spec.replicas.map_or(ReplicaHandover::None, ReplicaHandover::KeepLive),
        (false, false) => ReplicaHandover::DeleteHpa,
        _ => ReplicaHandover::None,
    }
}

/// Write the Gateway's HPA, or delete it when the Gateway moved off autoscaling.
async fn apply_hpa(client: &kube::Client, gw: &GatewayRef, pp: &PatchParams, delete: bool) -> Result<(), ProvisionError> {
    let hpas: Api<HorizontalPodAutoscaler> = Api::namespaced(client.clone(), &gw.namespace);
    let name = object_name(&gw.name, &gw.uid);
    match desired_hpa(gw) {
        Some(hpa) => {
            with_write_timeout("dataplane HPA apply", hpas.patch(&name, pp, &Patch::Apply(hpa))).await?;
        }
        None if delete => match with_write_timeout("dataplane HPA delete", hpas.delete(&name, &Default::default())).await {
            Ok(_) => {}
            Err(kube::Error::Api(e)) if e.code == 404 => {}
            Err(e) => return Err(e.into()),
        },
        None => {}
    }
    Ok(())
}

/// `GatewayRef` from a live Gateway object plus the ports the store knows
/// about (Gateway listeners and attached ListenerSets), its effective
/// GatewayParameters and its static address.
pub fn gateway_ref(
    gw: &Gateway,
    ports: Vec<ListenerPort>,
    params: GatewayParametersSpec,
    load_balancer_ip: Option<String>,
) -> Option<GatewayRef> {
    let infra = gw.spec.infrastructure.as_ref();
    Some(GatewayRef {
        namespace: gw.metadata.namespace.clone()?,
        name: gw.metadata.name.clone()?,
        uid: gw.metadata.uid.clone()?,
        ports,
        infra_labels: infra.and_then(|i| i.labels.clone()).unwrap_or_default(),
        infra_annotations: infra.and_then(|i| i.annotations.clone()).unwrap_or_default(),
        params,
        load_balancer_ip,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn tpl() -> DataplaneTemplate {
        DataplaneTemplate {
            image: "portus-gateway/dataplane:test".into(),
            image_pull_policy: "Never".into(),
            replicas: 2,
            service_type: "LoadBalancer".into(),
            service_annotations: BTreeMap::from([("lb/type".to_string(), "nlb".to_string())]),
            controller_addr: "portus-controller.portus:50051".into(),
            controller_namespace: "portus".into(),
            grpc_tls_secret: "portus-grpc-tls".into(),
            cert_validity: std::time::Duration::from_secs(86_400),
            log_level: "info".into(),
            log_format: None,
            access_log: false,
            body_buffer_mib: None,
            ledger_addr: None,
            tracing: None,
            threads: None,
            service_account: Some("portus-dataplane".into()),
            cpu_request: "250m".into(),
            memory_request: "256Mi".into(),
            memory_limit: "512Mi".into(),
            drain_delay_seconds: 5,
        }
    }

    fn tcp(port: u16) -> ListenerPort {
        ListenerPort { port, protocol: L4Protocol::Tcp }
    }

    fn udp(port: u16) -> ListenerPort {
        ListenerPort { port, protocol: L4Protocol::Udp }
    }

    fn gw() -> GatewayRef {
        GatewayRef {
            namespace: "infra".into(),
            name: "same-namespace".into(),
            uid: "uid-123".into(),
            ports: [443, 80, 443, 8080, 0, 9090].into_iter().map(tcp).collect(),
            infra_labels: BTreeMap::from([("team".to_string(), "edge".to_string())]),
            infra_annotations: BTreeMap::from([("note".to_string(), "x".to_string())]),
            params: GatewayParametersSpec::default(),
            load_balancer_ip: None,
        }
    }

    #[test]
    fn service_exposes_each_listener_port_once_and_is_owned_by_the_gateway() {
        let svc = desired_service(&gw(), &tpl());
        let spec = svc.spec.unwrap();
        let ports: Vec<i32> = spec.ports.unwrap().iter().map(|p| p.port).collect();
        assert_eq!(ports, vec![80, 443, 8080], "sorted, deduplicated, no port 0, metrics port excluded");
        assert_eq!(spec.type_.as_deref(), Some("LoadBalancer"));
        let sel = spec.selector.unwrap();
        assert_eq!(sel.get(LABEL_GATEWAY_NAME).map(String::as_str), Some("same-namespace"));
        assert_eq!(sel.get(LABEL_GATEWAY_NAMESPACE).map(String::as_str), Some("infra"));
        let meta = svc.metadata;
        assert_eq!(meta.name.as_deref(), Some("portus-same-namespace-uid123"));
        let owner = &meta.owner_references.unwrap()[0];
        assert_eq!(owner.kind, "Gateway");
        assert_eq!(owner.uid, "uid-123");
        assert_eq!(owner.controller, Some(true));
        let ann = meta.annotations.unwrap();
        assert_eq!(ann.get("lb/type").map(String::as_str), Some("nlb"));
        assert_eq!(ann.get("note").map(String::as_str), Some("x"), "infrastructure annotations propagate");
        let labels = meta.labels.unwrap();
        assert_eq!(labels.get("team").map(String::as_str), Some("edge"));
        assert_eq!(
            labels.get(LABEL_GATEWAY_API_NAME).map(String::as_str),
            Some("same-namespace"),
            "Gateway API standard gateway-name label (GatewayInfrastructure conformance)"
        );
    }

    #[test]
    fn udp_listeners_become_udp_ports_next_to_tcp_ports_with_the_same_number() {
        // udproute-simple (UDP 5300) next to a TCP listener on 5300: two Service
        // ports, two container ports, distinct names.
        let mut g = gw();
        g.ports = vec![udp(5300), tcp(5300), udp(5300), udp(53)];
        let svc = desired_service(&g, &tpl());
        let ports: Vec<(String, i32, String)> = svc
            .spec
            .unwrap()
            .ports
            .unwrap()
            .into_iter()
            .map(|p| (p.name.unwrap(), p.port, p.protocol.unwrap()))
            .collect();
        assert_eq!(
            ports,
            vec![
                ("udp-53".to_string(), 53, "UDP".to_string()),
                ("tcp-5300".to_string(), 5300, "TCP".to_string()),
                ("udp-5300".to_string(), 5300, "UDP".to_string()),
            ]
        );
        let dep = desired_deployment(&g, &tpl());
        let c = &dep.spec.template.spec.unwrap().containers[0];
        let cports: Vec<(String, String)> = c.ports.clone().unwrap().into_iter().map(|p| (p.name.unwrap(), p.protocol.unwrap())).collect();
        assert!(cports.contains(&("udp-5300".to_string(), "UDP".to_string())));
        assert!(cports.contains(&("tcp-5300".to_string(), "TCP".to_string())));
        assert_eq!(L4Protocol::of_listener("UDP"), L4Protocol::Udp);
        for proto in ["HTTP", "HTTPS", "TLS", "TCP"] {
            assert_eq!(L4Protocol::of_listener(proto), L4Protocol::Tcp, "{proto}");
        }
    }

    #[test]
    fn probe_target_uses_the_first_tcp_port_and_skips_udp_only_services() {
        let mut g = gw();
        g.ports = vec![udp(5300), tcp(8080)];
        let mut svc = desired_service(&g, &tpl());
        svc.spec.as_mut().unwrap().cluster_ip = Some("10.43.0.9".into());
        assert_eq!(probe_target(&svc), Some("10.43.0.9:8080".parse().unwrap()), "a UDP port cannot be connected to");
        g.ports = vec![udp(5300)];
        let mut svc = desired_service(&g, &tpl());
        svc.spec.as_mut().unwrap().cluster_ip = Some("10.43.0.9".into());
        assert_eq!(probe_target(&svc), None, "UDP-only Gateways publish on ready endpoints alone");
    }

    #[test]
    fn service_with_no_listeners_still_has_a_valid_port() {
        let mut g = gw();
        g.ports.clear();
        let svc = desired_service(&g, &tpl());
        let ports = svc.spec.unwrap().ports.unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 65535);
    }

    #[test]
    fn the_drain_delay_is_set_on_the_pods_and_the_grace_period_follows_it() {
        // (chart delay, PORTUS_DRAIN_DELAY_SECONDS, PORTUS_TERMINATION_GRACE_SECONDS and the pod's grace)
        for (delay, want_delay, want_grace) in [(5, "5", 35), (0, "0", 30), (12, "12", 42)] {
            let dep = desired_deployment(&gw(), &DataplaneTemplate { drain_delay_seconds: delay, ..tpl() });
            let pod = dep.spec.template.spec.unwrap();
            let envs: BTreeMap<String, String> =
                pod.containers[0].env.clone().unwrap().into_iter().map(|e| (e.name, e.value.unwrap_or_default())).collect();
            assert_eq!(envs["PORTUS_DRAIN_DELAY_SECONDS"], want_delay, "delay {delay}");
            assert_eq!(envs["PORTUS_TERMINATION_GRACE_SECONDS"], want_grace.to_string(), "delay {delay}: the dataplane checks its drain against this");
            assert_eq!(pod.termination_grace_period_seconds, Some(want_grace), "delay {delay}");
            assert!(!envs.contains_key("PORTUS_DRAIN_SECONDS"), "the drain limit stays the default");
        }
    }

    #[test]
    fn a_malformed_drain_delay_falls_back_to_the_default() {
        for (raw, want) in [(None, 5), (Some("12"), 12), (Some(" 7 "), 7), (Some("5s"), 5), (Some("-1"), 5)] {
            assert_eq!(drain_delay_from(raw), want, "{raw:?}");
        }
    }

    #[test]
    fn deployment_pins_the_gateway_and_talks_tls_to_the_controller() {
        let dep = desired_deployment(&gw(), &tpl());
        let spec = dep.spec;
        assert_eq!(spec.replicas, Some(2));
        let ru = spec.strategy.unwrap().rolling_update.unwrap();
        assert_eq!(ru.max_unavailable, Some(IntOrString::Int(0)));
        let pod = spec.template.spec.unwrap();
        assert_eq!(pod.automount_service_account_token, Some(false));
        assert_eq!(pod.service_account_name.as_deref(), Some("portus-dataplane"));
        let c = &pod.containers[0];
        let readiness = c.readiness_probe.as_ref().unwrap();
        assert_eq!(readiness.initial_delay_seconds, Some(1));
        assert_eq!(readiness.period_seconds, Some(1), "the suite gates on all pods in the namespace being Ready");
        let envs: BTreeMap<String, String> = c
            .env
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.value.unwrap_or_default()))
            .collect();
        assert_eq!(envs["GATEWAY_NAMESPACE"], "infra");
        assert_eq!(envs["GATEWAY_NAME"], "same-namespace");
        assert_eq!(envs["CONTROLLER_ADDR"], "portus-controller.portus:50051");
        assert!(!envs.contains_key("BOUND_PORTS"), "listener ports come from the config stream, not env");
        assert!(!envs.contains_key("DATAPLANE_THREADS"), "threads are sized by the dataplane unless the chart sets them");
        assert_eq!(envs["PORTUS_ACCESS_LOG"], "false", "access log off by default");
        assert_eq!(envs["GRPC_TLS_CA"], "/etc/grpc-tls/ca.crt");
        let volumes = pod.volumes.clone().unwrap();
        assert_eq!(
            volumes[0].secret.as_ref().unwrap().secret_name.as_deref(),
            Some("portus-same-namespace-uid123"),
            "mounts the Gateway-owned copy in its own namespace, not the controller's Secret"
        );
        // The last applied config survives a container restart, in memory
        // only: it carries TLS private keys.
        let cache = volumes.iter().find(|v| v.name == "config-cache").expect("config cache volume");
        let empty_dir = cache.empty_dir.as_ref().expect("emptyDir");
        assert_eq!(empty_dir.medium.as_deref(), Some("Memory"));
        assert_eq!(empty_dir.size_limit, Some(Quantity("20Mi".into())), "two copies at the 8 MiB cache cap while one replaces the other");
        let mount = c.volume_mounts.as_ref().unwrap().iter().find(|m| m.name == "config-cache").expect("mounted");
        assert_eq!(envs["PORTUS_CONFIG_CACHE"], format!("{}/config.pb", mount.mount_path));
        assert_ne!(mount.read_only, Some(true));
        let names: Vec<String> = c.ports.clone().unwrap().into_iter().filter_map(|p| p.name).collect();
        assert_eq!(names, vec!["tcp-80", "tcp-443", "tcp-8080", "health", "metrics"]);
        // Pod Security "restricted": no escalation, non-root, all capabilities
        // dropped but NET_BIND_SERVICE, and a seccomp profile.
        let sc = c.security_context.as_ref().unwrap();
        assert_eq!(sc.read_only_root_filesystem, Some(true));
        assert_eq!(sc.allow_privilege_escalation, Some(false));
        let caps = sc.capabilities.as_ref().unwrap();
        assert_eq!((caps.drop.as_deref(), caps.add.as_deref()), (Some(&["ALL".to_string()][..]), Some(&["NET_BIND_SERVICE".to_string()][..])));
        let pod_sc = pod.security_context.as_ref().unwrap();
        assert_eq!(pod_sc.run_as_non_root, Some(true));
        assert_eq!(pod_sc.seccomp_profile.as_ref().map(|p| p.type_.as_str()), Some("RuntimeDefault"));
        // Selector labels are a subset of pod labels.
        let pod_labels = spec.template.metadata.unwrap().labels.unwrap();
        for (k, v) in spec.selector.match_labels.unwrap() {
            assert_eq!(pod_labels.get(&k), Some(&v));
        }
    }

    #[test]
    fn two_or_more_replicas_spread_across_nodes_and_zones() {
        for (replicas, spread) in [(1, false), (2, true), (3, true)] {
            let mut t = tpl();
            t.replicas = replicas;
            let pod = desired_deployment(&gw(), &t).spec.template.spec.unwrap();
            if !spread {
                assert!(pod.affinity.is_none() && pod.topology_spread_constraints.is_none(), "replicas={replicas}");
                continue;
            }
            let selector = Some(LabelSelector { match_labels: Some(pod_selector(&gw())), ..Default::default() });
            let anti = pod.affinity.and_then(|a| a.pod_anti_affinity).expect("pod anti-affinity");
            assert!(anti.required_during_scheduling_ignored_during_execution.is_none(), "preferred, never required");
            let preferred = anti.preferred_during_scheduling_ignored_during_execution.expect("preferred terms");
            assert_eq!(preferred.len(), 1);
            assert_eq!(preferred[0].pod_affinity_term.topology_key, "kubernetes.io/hostname");
            assert_eq!(preferred[0].pod_affinity_term.label_selector, selector);
            let spread = pod.topology_spread_constraints.expect("topology spread");
            assert_eq!(spread.len(), 1);
            assert_eq!(spread[0].topology_key, "topology.kubernetes.io/zone");
            assert_eq!(spread[0].when_unsatisfiable, "ScheduleAnyway");
            assert_eq!(spread[0].max_skew, 1);
            assert_eq!(spread[0].label_selector, selector);
        }
    }

    #[test]
    fn cert_validity_is_a_day_by_default_and_refuses_bad_or_short_values() {
        assert_eq!(cert_validity(None), Ok(std::time::Duration::from_secs(86_400)));
        assert_eq!(cert_validity(Some(" 600 ")), Ok(std::time::Duration::from_secs(600)));
        for bad in ["599", "120", "1d", "", "-1", "86400s"] {
            let err = cert_validity(Some(bad)).unwrap_err();
            assert!(err.contains("PORTUS_DATAPLANE_CERT_VALIDITY_SECONDS") && err.contains("600"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn gateway_secret_holds_its_own_certificate_and_no_release_secret_keys() {
        use crate::dataplane_identity::{Issuer, CA_BUNDLE, CA_KEY, CERT, KEY};
        use k8s_openapi::ByteString;
        use portus_types::mtls::testing::TestCa;
        let ca = TestCa::new("ca");
        let (server_cert, server_key) = ca.leaf(&["portus-controller"], &[]);
        let release = Secret {
            metadata: ObjectMeta { name: Some("portus-grpc-tls".into()), namespace: Some("portus".into()), ..Default::default() },
            data: Some(BTreeMap::from([
                (CA_BUNDLE.to_string(), ByteString(ca.pem.clone().into_bytes())),
                (CA_KEY.to_string(), ByteString(ca.key_pem.clone().into_bytes())),
                (CERT.to_string(), ByteString(server_cert.clone().into_bytes())),
                (KEY.to_string(), ByteString(server_key.clone().into_bytes())),
            ])),
            ..Default::default()
        };
        let issuer = Issuer::from_source(&release, tpl().cert_validity).unwrap();
        let data = issuer.secret_data(&gw().namespace, &gw().name, None, std::time::SystemTime::now()).unwrap();
        let secret = desired_identity_secret(&gw(), data);

        assert_eq!(secret.metadata.name.as_deref(), Some("portus-same-namespace-uid123"), "same name as the Deployment it feeds");
        assert_eq!(secret.metadata.namespace.as_deref(), Some("infra"), "lives where the dataplane pods run");
        assert_eq!(secret.metadata.owner_references.unwrap()[0].uid, "uid-123");
        assert_eq!(secret.metadata.labels.unwrap()[LABEL_COMPONENT], "dataplane");
        let data = secret.data.unwrap();
        assert_eq!(data.keys().map(String::as_str).collect::<Vec<_>>(), vec![CA_BUNDLE, CERT, KEY]);
        assert_ne!(data[KEY].0, server_key.as_bytes(), "the controller's server key stays in the release namespace");
        assert_ne!(data[CERT].0, server_cert.as_bytes());
        assert!(!data.values().any(|v| v.0 == ca.key_pem.as_bytes()), "the CA key stays in the release namespace");
    }

    #[test]
    fn only_the_configured_secret_in_the_controller_namespace_is_the_tls_source() {
        let t = tpl();
        assert!(t.is_grpc_tls_source("portus", "portus-grpc-tls"));
        assert!(!t.is_grpc_tls_source("infra", "portus-grpc-tls"), "a same-named Secret elsewhere is not ours");
        assert!(!t.is_grpc_tls_source("portus", "other"));
    }

    #[test]
    fn pdb_keeps_one_pod_when_replicated() {
        let pdb = desired_pdb(&gw(), &tpl());
        assert_eq!(pdb.spec.unwrap().min_available, Some(IntOrString::Int(1)));
        let mut t = tpl();
        t.replicas = 1;
        let pdb = desired_pdb(&gw(), &t);
        assert_eq!(pdb.spec.unwrap().min_available, Some(IntOrString::Int(0)));
    }

    /// Every GatewayParameters field reaches the object it configures; a
    /// field left out keeps the chart's value.
    #[test]
    fn gateway_parameters_render_into_the_deployment_service_and_pdb() {
        use crate::policy_types::GatewayServiceParameters;
        use k8s_openapi::api::core::v1::Toleration;
        let resources = ResourceRequirements {
            requests: Some(BTreeMap::from([("cpu".to_string(), Quantity("2".into()))])),
            ..Default::default()
        };
        let toleration = Toleration { key: Some("dedicated".into()), operator: Some("Exists".into()), ..Default::default() };
        let mut g = gw();
        g.params = GatewayParametersSpec {
            replicas: Some(3),
            resources: Some(resources.clone()),
            service: Some(GatewayServiceParameters {
                type_: Some("ClusterIP".into()),
                annotations: Some(BTreeMap::from([
                    ("own".to_string(), "1".to_string()),
                    ("lb/type".to_string(), "internet-facing".to_string()),
                ])),
                load_balancer_class: Some("example.com/lb".into()),
                external_traffic_policy: Some("Local".into()),
            }),
            node_selector: Some(BTreeMap::from([("pool".to_string(), "edge".to_string())])),
            tolerations: Some(vec![toleration.clone()]),
            ..Default::default()
        };
        g.load_balancer_ip = Some("203.0.113.9".into());

        let dep = desired_deployment(&g, &tpl());
        assert_eq!(dep.spec.replicas, Some(3));
        let pod = dep.spec.template.spec.unwrap();
        assert_eq!(pod.containers[0].resources, Some(resources));
        assert_eq!(pod.node_selector.unwrap()["pool"], "edge");
        assert_eq!(pod.tolerations, Some(vec![toleration]));

        let svc = desired_service(&g, &tpl());
        let spec = svc.spec.unwrap();
        assert_eq!(spec.type_.as_deref(), Some("ClusterIP"));
        assert_eq!(spec.load_balancer_class.as_deref(), Some("example.com/lb"));
        assert_eq!(spec.external_traffic_policy.as_deref(), Some("Local"));
        assert_eq!(spec.load_balancer_ip.as_deref(), Some("203.0.113.9"));
        let ann = svc.metadata.annotations.unwrap();
        assert_eq!(ann.get("own").map(String::as_str), Some("1"));
        assert_eq!(ann["lb/type"], "nlb", "the chart's annotations win over the parameters'");
        assert_eq!(ann.get("note").map(String::as_str), Some("x"), "infrastructure annotations still propagate");
        assert!(desired_hpa(&g).is_none());

        // Nothing set: the chart's values.
        let plain = gw();
        let dep = desired_deployment(&plain, &tpl());
        assert_eq!(dep.spec.replicas, Some(2));
        let pod = dep.spec.template.spec.unwrap();
        assert_eq!(pod.containers[0].resources.as_ref().unwrap().limits.as_ref().unwrap()["memory"], Quantity("512Mi".into()));
        assert_eq!((pod.node_selector, pod.tolerations), (None, None));
        let spec = desired_service(&plain, &tpl()).spec.unwrap();
        assert_eq!(spec.type_.as_deref(), Some("LoadBalancer"));
        assert_eq!((spec.load_balancer_class, spec.external_traffic_policy, spec.load_balancer_ip), (None, None, None));
    }

    /// With autoscaling the HPA owns the replica count, so the Deployment
    /// leaves it unset; the PDB follows the HPA's floor and stays valid at 1.
    #[test]
    fn autoscaling_hands_replicas_to_an_hpa_and_the_pdb_follows_its_floor() {
        use crate::policy_types::GatewayAutoscaling;
        let mut g = gw();
        g.params.autoscaling = Some(GatewayAutoscaling { min_replicas: 2, max_replicas: 6, target_cpu_utilization_percentage: 75 });
        assert_eq!(desired_deployment(&g, &tpl()).spec.replicas, None);
        let hpa = desired_hpa(&g).unwrap();
        assert_eq!(hpa.metadata.name.as_deref(), Some("portus-same-namespace-uid123"));
        assert_eq!(hpa.metadata.owner_references.unwrap()[0].uid, "uid-123");
        let spec = hpa.spec;
        assert_eq!(spec.scale_target_ref.kind, "Deployment");
        assert_eq!(spec.scale_target_ref.name, "portus-same-namespace-uid123");
        assert_eq!((spec.min_replicas, spec.max_replicas), (Some(2), 6));
        let metrics = spec.metrics.unwrap();
        assert_eq!(metrics[0].resource.as_ref().unwrap().target.average_utilization, Some(75));
        assert_eq!(desired_pdb(&g, &tpl()).spec.unwrap().min_available, Some(IntOrString::Int(1)));

        g.params.autoscaling.as_mut().unwrap().min_replicas = 1;
        assert_eq!(desired_pdb(&g, &tpl()).spec.unwrap().min_available, Some(IntOrString::Int(0)), "a floor of 1 must still drain");
        let mut one = gw();
        one.params.replicas = Some(1);
        assert_eq!(desired_pdb(&one, &tpl()).spec.unwrap().min_available, Some(IntOrString::Int(0)));
    }

    #[test]
    fn exposure_annotations_from_the_gateway_need_the_class_to_allow_them() {
        let infra = BTreeMap::from([
            ("metallb.universe.tf/loadBalancerIPs".to_string(), "10.0.0.9".to_string()),
            ("service.beta.kubernetes.io/aws-load-balancer-scheme".to_string(), "internet-facing".to_string()),
            ("io.cilium/lb-ipam-ips".to_string(), "10.0.0.8".to_string()),
            ("team".to_string(), "edge".to_string()),
        ]);
        let (kept, dropped) = gateway_service_annotations(&infra, &GatewayParametersSpec::default());
        assert_eq!(kept, BTreeMap::from([("team".to_string(), "edge".to_string())]));
        assert_eq!(
            dropped,
            ["io.cilium/lb-ipam-ips", "metallb.universe.tf/loadBalancerIPs", "service.beta.kubernetes.io/aws-load-balancer-scheme"]
        );
        let allow = GatewayParametersSpec { allow_gateway_exposure_annotations: Some(true), ..Default::default() };
        assert_eq!(gateway_service_annotations(&infra, &allow), (infra.clone(), Vec::new()));

        let mut g = gw();
        g.infra_annotations = infra;
        let ann = desired_service(&g, &tpl()).metadata.annotations.unwrap();
        assert!(!ann.contains_key("metallb.universe.tf/loadBalancerIPs"), "{ann:?}");
        assert_eq!(ann["team"], "edge");
        let pod_ann = desired_deployment(&g, &tpl()).spec.template.metadata.unwrap().annotations.unwrap_or_default();
        assert_eq!(pod_ann.get("team").map(String::as_str), Some("edge"), "other objects keep every key");
    }

    #[test]
    fn an_autoscaled_gateway_starts_at_the_hpa_floor() {
        use crate::policy_types::GatewayAutoscaling;
        let mut g = gw();
        g.params.autoscaling = Some(GatewayAutoscaling { min_replicas: 3, max_replicas: 6, target_cpu_utilization_percentage: 75 });
        assert_eq!(deployment_to_apply(&g, &tpl(), None).spec.replicas, Some(3), "first apply");
        let live = Deployment::default();
        assert_eq!(deployment_to_apply(&g, &tpl(), Some(&live)).spec.replicas, None, "later applies leave it to the HPA");
        assert_eq!(deployment_to_apply(&gw(), &tpl(), None).spec.replicas, Some(2), "fixed replicas unchanged");
    }

    /// Who owns the live Deployment's replicas decides the switch: pin the
    /// live count before the HPA takes over, delete the HPA only when
    /// leaving autoscaling.
    #[test]
    fn switching_to_and_from_autoscaling_hands_the_replica_count_over() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{FieldsV1, ManagedFieldsEntry};
        let live = |manager: &str, replicas: i32| Deployment {
            metadata: ObjectMeta {
                managed_fields: Some(vec![ManagedFieldsEntry {
                    manager: Some(manager.into()),
                    operation: Some("Apply".into()),
                    fields_v1: Some(FieldsV1(serde_json::json!({"f:spec": {"f:replicas": {}, "f:template": {}}}))),
                    ..Default::default()
                }]),
                ..Default::default()
            },
            spec: DeploymentSpec { replicas: Some(replicas), ..Default::default() },
            ..Default::default()
        };
        let fixed = live(FIELD_MANAGER, 5);
        let scaled = live("kube-controller-manager", 4);
        let cases = [
            (None, true, ReplicaHandover::None),
            (None, false, ReplicaHandover::None),
            (Some(&fixed), true, ReplicaHandover::KeepLive(5)),
            (Some(&fixed), false, ReplicaHandover::None),
            (Some(&scaled), true, ReplicaHandover::None),
            (Some(&scaled), false, ReplicaHandover::DeleteHpa),
        ];
        for (live, autoscaling, want) in cases {
            assert_eq!(replica_handover(live, autoscaling), want, "{:?} autoscaling={autoscaling}", live.map(|d| d.spec.replicas));
        }
    }

    #[test]
    fn explicit_threads_access_log_and_log_format_reach_the_pod_env() {
        let mut t = tpl();
        t.threads = Some(8);
        t.access_log = true;
        t.body_buffer_mib = Some(64);
        t.log_format = Some("json".into());
        let dep = desired_deployment(&gw(), &t);
        let envs: BTreeMap<String, String> = dep.spec.template.spec.unwrap().containers[0]
            .env
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.value.unwrap_or_default()))
            .collect();
        assert_eq!(envs["DATAPLANE_THREADS"], "8");
        assert_eq!(envs["PORTUS_ACCESS_LOG"], "true");
        assert_eq!(envs["PORTUS_BODY_BUFFER_MIB"], "64");
        assert_eq!(envs["LOG_FORMAT"], "json");
    }

    fn pod_env(dep: Deployment) -> BTreeMap<String, String> {
        dep.spec.template.spec.unwrap().containers[0]
            .env
            .clone()
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.value.unwrap_or_default()))
            .collect()
    }

    #[test]
    fn tracing_reaches_the_pod_env_only_when_an_endpoint_is_set() {
        let off = pod_env(desired_deployment(&gw(), &tpl()));
        assert!(off.keys().all(|k| !k.starts_with("OTEL_")), "no OTEL_* without an endpoint: {off:?}");

        let mut t = tpl();
        t.tracing = Some(TracingTemplate {
            endpoint: "http://otel-collector.observability:4317".into(),
            sampler: Some("parentbased_traceidratio".into()),
            sampler_arg: Some("0.1".into()),
        });
        let on = pod_env(desired_deployment(&gw(), &t));
        assert_eq!(on["OTEL_EXPORTER_OTLP_ENDPOINT"], "http://otel-collector.observability:4317");
        assert_eq!(on["OTEL_SERVICE_NAME"], "portus-dataplane");
        assert_eq!(on["OTEL_RESOURCE_ATTRIBUTES"], "k8s.namespace.name=infra,gateway.name=same-namespace");
        assert_eq!(on["OTEL_TRACES_SAMPLER"], "parentbased_traceidratio");
        assert_eq!(on["OTEL_TRACES_SAMPLER_ARG"], "0.1");

        t.tracing.as_mut().unwrap().sampler = None;
        t.tracing.as_mut().unwrap().sampler_arg = None;
        let defaults = pod_env(desired_deployment(&gw(), &t));
        assert!(!defaults.contains_key("OTEL_TRACES_SAMPLER"), "the dataplane's default sampler applies");
        assert!(!defaults.contains_key("OTEL_TRACES_SAMPLER_ARG"));
    }

    #[test]
    fn chart_booleans_parse_like_kubernetes() {
        for v in ["true", "True", "1", "yes", "on", " true "] {
            assert!(parse_bool(v), "{v}");
        }
        for v in ["false", "0", "no", "off", "", "nonsense"] {
            assert!(!parse_bool(v), "{v}");
        }
    }

    #[test]
    fn address_is_withheld_until_the_service_has_a_ready_endpoint() {
        use crate::store::{ConfigStore, ServiceKey};
        let store = ConfigStore::new();
        let svc = Service {
            metadata: ObjectMeta {
                name: Some("portus-gw-abcdef12".into()),
                namespace: Some("infra".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(!service_has_ready_endpoints(&store, &svc), "no EndpointSlice seen yet");
        // A slice with zero ready addresses (pod still starting) is not enough.
        store.services.endpoints.insert(
            ServiceKey { namespace: "infra".into(), name: "portus-gw-abcdef12".into(), port: 443 },
            vec![],
        );
        assert!(!service_has_ready_endpoints(&store, &svc));
        store.services.endpoints.insert(
            ServiceKey { namespace: "infra".into(), name: "portus-gw-abcdef12".into(), port: 443 },
            vec![portus_types::BackendEndpoint { address: "10.42.0.9".into(), port: 443 }],
        );
        assert!(service_has_ready_endpoints(&store, &svc));
        // Another Service's endpoints do not count.
        let other = Service {
            metadata: ObjectMeta { name: Some("portus-other-00000000".into()), namespace: Some("infra".into()), ..Default::default() },
            ..Default::default()
        };
        assert!(!service_has_ready_endpoints(&store, &other));
    }

    #[test]
    fn probe_target_uses_cluster_ip_and_first_port() {
        use k8s_openapi::api::core::v1::ServiceSpec;
        let mut svc = Service {
            spec: Some(ServiceSpec {
                cluster_ip: Some("10.43.0.5".into()),
                ports: Some(vec![
                    ServicePort { port: 8883, ..Default::default() },
                    ServicePort { port: 443, ..Default::default() },
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(probe_target(&svc), Some("10.43.0.5:8883".parse().unwrap()));
        svc.spec.as_mut().unwrap().cluster_ip = Some("None".into());
        assert_eq!(probe_target(&svc), None, "headless Services are not probed");
        svc.spec.as_mut().unwrap().cluster_ip = None;
        assert_eq!(probe_target(&svc), None, "no ClusterIP allocated yet");
        svc.spec = None;
        assert_eq!(probe_target(&svc), None);
    }

    #[tokio::test]
    async fn tcp_reachable_distinguishes_listening_refused_and_blackholed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let t = std::time::Duration::from_millis(500);
        assert!(tcp_reachable(open, t).await);
        drop(listener);
        // Nothing listening → refused → not reachable.
        assert!(!tcp_reachable(open, t).await);
        // A non-routable address behaves like a not-yet-programmed ClusterIP:
        // the SYN is never answered and the probe times out.
        let blackhole: std::net::SocketAddr = "10.255.255.1:9".parse().unwrap();
        let started = std::time::Instant::now();
        assert!(!tcp_reachable(blackhole, std::time::Duration::from_millis(300)).await);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn addresses_changed_detects_appearance_and_value_changes() {
        let none: Vec<GatewayAddress> = vec![];
        assert!(!addresses_changed(&none, &[]));
        assert!(addresses_changed(&none, &[("IPAddress".into(), "10.43.0.5".into())]));
        let current = vec![GatewayAddress { type_: Some("IPAddress".into()), value: "10.43.0.5".into() }];
        assert!(!addresses_changed(&current, &[("IPAddress".into(), "10.43.0.5".into())]));
        assert!(addresses_changed(&current, &[("IPAddress".into(), "10.43.0.6".into())]));
        assert!(addresses_changed(&current, &[]));
        // Untyped current addresses default to IPAddress.
        let untyped = vec![GatewayAddress { type_: None, value: "10.43.0.5".into() }];
        assert!(!addresses_changed(&untyped, &[("IPAddress".into(), "10.43.0.5".into())]));
    }

    /// Gateway API v1.7 GatewayNameMaximumLength: a Gateway name may be 253
    /// characters, a label value at most 63. Every name label on the generated
    /// objects stays a valid label value, short names are used verbatim (so
    /// selectors of existing Deployments do not change), and two long names
    /// that share a 63-character prefix still get different values.
    #[test]
    fn gateway_name_labels_stay_valid_label_values_for_253_character_names() {
        let prefix = "gateway-name-maximum-length-";
        let long = format!("{prefix}{}", "a".repeat(253 - prefix.len()));
        let other = format!("{}b", &long[..252]);
        let value = gateway_label_value(&long);
        assert!(value.len() <= 63, "{value}");
        assert!(value.starts_with(prefix));
        assert!(value.chars().last().is_some_and(|c| c.is_ascii_alphanumeric()), "{value}");
        assert_ne!(value, gateway_label_value(&other), "distinct names, distinct values");
        assert_eq!(value, gateway_label_value(&long), "stable");
        assert_eq!(gateway_label_value("same-namespace"), "same-namespace");
        let exactly_63 = "g".repeat(63);
        assert_eq!(gateway_label_value(&exactly_63), exactly_63);

        let gw = GatewayRef { name: long.clone(), ..gw() };
        for (k, v) in common_labels(&gw).iter().chain(pod_selector(&gw).iter()) {
            assert!(v.len() <= 63, "label {k}={v} longer than 63");
        }
        assert_eq!(common_labels(&gw)[LABEL_GATEWAY_API_NAME], value);
        assert_eq!(pod_selector(&gw)[LABEL_GATEWAY_NAME], value);
    }

    /// The EndpointSlice of a Gateway's dataplane Service carries the Service's
    /// labels; the watch maps it back to the Gateway by those labels, which for
    /// a name over 63 characters hold the shortened value, not the name.
    #[test]
    fn labelled_objects_map_back_to_their_gateway_including_253_character_names() {
        let long = format!("gw-{}", "a".repeat(250));
        let names = [("infra", "short"), ("infra", long.as_str()), ("other", "short")];
        let labels = |name: &str, ns: &str| BTreeMap::from([
            (LABEL_GATEWAY_NAME.to_string(), gateway_label_value(name)),
            (LABEL_GATEWAY_NAMESPACE.to_string(), ns.to_string()),
        ]);
        let find = |l: &BTreeMap<String, String>| gateway_for_labels(l, names.iter().copied());
        assert_eq!(find(&labels(&long, "infra")), Some(("infra".to_string(), long.clone())));
        assert_eq!(find(&labels("short", "other")), Some(("other".to_string(), "short".to_string())));
        assert_eq!(find(&labels("missing", "infra")), None);
        assert_eq!(find(&BTreeMap::new()), None, "unlabelled slices map to nothing");
    }

    #[test]
    fn object_names_stay_dns_labels_and_change_with_the_gateway_uid() {
        assert_eq!(object_name("gw", "3f9c2d1e-aaaa-bbbb-cccc-000000000000"), "portus-gw-3f9c2d1e");
        // A recreated Gateway (new UID) gets new object names: no clash with
        // stale Endpoints of the previous incarnation.
        assert_ne!(object_name("gw", "uid-one"), object_name("gw", "uid-two"));
        let long = "a".repeat(80);
        let n = object_name(&long, "0123456789abcdef");
        assert!(n.len() <= 63, "{n}");
        assert!(n.starts_with("portus-aaaa"));
        assert!(n.ends_with("-01234567"));
        assert_eq!(n, object_name(&long, "0123456789abcdef"), "stable");
        assert_eq!(object_name("gw", ""), "portus-gw-nouid");
    }

    #[test]
    fn addresses_prefer_load_balancer_ingress_then_cluster_ip() {
        use k8s_openapi::api::core::v1::{LoadBalancerIngress, LoadBalancerStatus, ServiceStatus};
        let mut svc = desired_service(&gw(), &tpl());
        svc.spec.as_mut().unwrap().cluster_ip = Some("10.43.0.7".into());
        assert!(load_balancer_pending(&svc));
        let addrs = addresses_from_service(&svc);
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].value, "10.43.0.7");
        assert_eq!(addrs[0].type_.as_deref(), Some("IPAddress"));

        svc.status = Some(ServiceStatus {
            load_balancer: Some(LoadBalancerStatus {
                ingress: Some(vec![
                    LoadBalancerIngress { ip: Some("203.0.113.9".into()), ..Default::default() },
                    LoadBalancerIngress { hostname: Some("lb.example.net".into()), ..Default::default() },
                ]),
            }),
            ..Default::default()
        });
        assert!(!load_balancer_pending(&svc));
        let addrs = addresses_from_service(&svc);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].value, "203.0.113.9");
        assert_eq!(addrs[1].type_.as_deref(), Some("Hostname"));

        // ClusterIP services are never "pending".
        svc.spec.as_mut().unwrap().type_ = Some("ClusterIP".into());
        assert!(!load_balancer_pending(&svc));
    }

}
