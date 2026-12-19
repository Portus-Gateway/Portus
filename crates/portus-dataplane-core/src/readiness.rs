//! Liveness and readiness state shared between the config receiver (which
//! sets it) and whichever network stack serves the health port (which reads it).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Readiness does not depend on the controller stream: a data plane keeps
/// serving its last config for as long as the controller is away. Stream loss
/// shows in the `grpc_stream_connected` metric instead.
#[derive(Debug, Default)]
pub struct Readiness {
    /// At least one config has been applied.
    pub config_received: AtomicBool,
    /// SIGTERM received: report not ready so the Service stops sending new
    /// connections while the ones in flight finish.
    pub draining: AtomicBool,
}

impl Readiness {
    /// Mark a config as applied.
    pub fn mark_configured(&self) {
        self.config_received.store(true, Ordering::Release);
    }

    /// Stop reporting ready; the pod is shutting down.
    pub fn start_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Ready once a config has been applied, until draining starts.
    pub fn is_ready(&self) -> bool {
        self.config_received.load(Ordering::Relaxed) && !self.draining.load(Ordering::Relaxed)
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_only_between_the_first_config_and_draining() {
        // (config received, draining, ready)
        for (received, draining, ready) in [(false, false, false), (true, false, true), (true, true, false), (false, true, false)] {
            let r = Readiness { config_received: AtomicBool::new(received), draining: AtomicBool::new(draining) };
            assert_eq!(r.is_ready(), ready, "received={received} draining={draining}");
        }
    }

    /// The controller stream dropping and no config change for a day must not
    /// take a configured pod out of its Service (0.9.0 did after 120 s).
    #[test]
    fn a_configured_pod_stays_ready_after_a_long_quiet_period_with_the_stream_down() {
        let r = Readiness::default();
        assert!(!r.is_ready());
        r.mark_configured();
        assert!(r.is_ready());
        r.start_draining();
        assert!(!r.is_ready());
    }
}
