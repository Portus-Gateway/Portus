//! Prometheus metrics, on the default registry (served on the ops port).

use std::sync::LazyLock;

use prometheus::{IntCounter, IntCounterVec, Opts};

pub struct Metrics {
    /// Upstream logins by result: ok, failed (code exchange or ID token
    /// refused), upstream_denied, unbound (callback in another browser).
    pub logins: IntCounterVec,
    pub tokens: IntCounter,
    /// Authorization codes presented twice; each revokes what it produced.
    /// A likely stolen code: worth an alert.
    pub code_replays: IntCounter,
    /// Refused requests by OAuth error code.
    pub denials: IntCounterVec,
}

pub static METRICS: LazyLock<Metrics> = LazyLock::new(|| {
    let r = prometheus::default_registry();
    let logins = IntCounterVec::new(Opts::new("portus_idp_logins_total", "Upstream logins by result"), &["result"]).expect("metric");
    let tokens = IntCounter::new("portus_idp_tokens_issued_total", "Token responses issued").expect("metric");
    let code_replays = IntCounter::new("portus_idp_code_replays_total", "Authorization codes presented more than once").expect("metric");
    let denials = IntCounterVec::new(Opts::new("portus_idp_denials_total", "Refused requests by error code"), &["error"]).expect("metric");
    for c in [Box::new(logins.clone()) as Box<dyn prometheus::core::Collector>, Box::new(tokens.clone()), Box::new(code_replays.clone()), Box::new(denials.clone())] {
        let _ = r.register(c);
    }
    Metrics { logins, tokens, code_replays, denials }
});
