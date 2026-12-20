/// The dataplane's health port: `/healthz`, `/readyz`.
pub const DATAPLANE_HEALTH_PORT: u16 = 8081;
/// The dataplane's metrics port: `/metrics`.
pub const DATAPLANE_METRICS_PORT: u16 = 9090;
/// Ports every dataplane binds for itself. A Gateway listener on one is
/// refused (`PortUnavailable`) and the listener manager never binds one.
pub const DATAPLANE_RESERVED_PORTS: [u16; 2] = [DATAPLANE_HEALTH_PORT, DATAPLANE_METRICS_PORT];

pub mod lower;
pub mod panic;

#[cfg(feature = "https-client")]
pub mod https;
#[cfg(feature = "jwks")]
pub mod jwks;
#[cfg(feature = "idp")]
pub mod idp;
#[cfg(feature = "mtls")]
pub mod mtls;
#[cfg(feature = "logging")]
pub mod logging;

/// The `CompiledConfig` schema the controller sends and the data plane
/// expects. A different major is refused on both ends; a different minor is
/// logged and accepted.
pub const SCHEMA_VERSION: &str = "1.1.0";

pub mod proto {
    pub mod portus {
        pub mod config {
            pub mod v1 {
                tonic::include_proto!("portus.config.v1");
            }
        }
        pub mod ledger {
            pub mod v1 {
                tonic::include_proto!("portus.ledger.v1");
            }
        }
    }

    /// OTLP (vendored opentelemetry-proto), for exporting traces.
    pub mod opentelemetry {
        pub mod proto {
            pub mod common {
                pub mod v1 {
                    tonic::include_proto!("opentelemetry.proto.common.v1");
                }
            }
            pub mod resource {
                pub mod v1 {
                    tonic::include_proto!("opentelemetry.proto.resource.v1");
                }
            }
            pub mod trace {
                pub mod v1 {
                    tonic::include_proto!("opentelemetry.proto.trace.v1");
                }
            }
            pub mod collector {
                pub mod trace {
                    pub mod v1 {
                        tonic::include_proto!("opentelemetry.proto.collector.trace.v1");
                    }
                }
            }
        }
    }
}

// Re-export for convenience
pub use proto::portus::config::v1::*;

/// Data plane shutdown timing, shared by the provisioner (the pod's grace
/// period) and the data plane (its defaults and startup check).
pub mod drain {
    /// Default seconds a data plane keeps accepting after SIGTERM while
    /// reporting unready (chart value `dataplane.drainDelaySeconds`).
    pub const DELAY_SECONDS: u64 = 5;
    /// Seconds it then waits for requests and TCP sessions in flight.
    pub const DRAIN_SECONDS: u64 = 25;
    /// The default `terminationGracePeriodSeconds`.
    pub const TERMINATION_GRACE_SECONDS: u64 = termination_grace_seconds(DELAY_SECONDS);

    /// A pod's `terminationGracePeriodSeconds` for a drain delay of `delay`:
    /// delay and drain, plus 5 s for the process to exit before the kubelet
    /// kills it.
    pub const fn termination_grace_seconds(delay: u64) -> u64 {
        delay.saturating_add(DRAIN_SECONDS + 5)
    }
}

/// Largest encoded config a data plane caches for a container restart while
/// the controller is unreachable (about 8x a config with 1,000 routes and 100
/// certificates). The cache lives in a memory-backed emptyDir.
pub const CONFIG_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;
