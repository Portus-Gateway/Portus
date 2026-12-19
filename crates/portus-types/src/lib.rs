#[cfg(feature = "jwks")]
pub mod jwks;
#[cfg(feature = "idp")]
pub mod idp;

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
    /// Seconds a data plane keeps accepting after SIGTERM while reporting unready.
    pub const DELAY_SECONDS: u64 = 5;
    /// Seconds it then waits for requests and L4 sessions in flight.
    pub const DRAIN_SECONDS: u64 = 25;
    /// A provisioned pod's `terminationGracePeriodSeconds`: delay and drain,
    /// plus 5 s for the process to exit before the kubelet kills it.
    pub const TERMINATION_GRACE_SECONDS: u64 = DELAY_SECONDS + DRAIN_SECONDS + 5;
}
